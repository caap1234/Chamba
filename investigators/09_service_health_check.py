#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
09. Service Health & Exposure Check
Plataformas: Linux (cPanel, DirectAdmin, Genérico) y Windows Server
Uso:
  python3 09_service_health_check.py
  python3 09_service_health_check.py --server cpanel
  python3 09_service_health_check.py --server directadmin
  python3 09_service_health_check.py --check-miners

Audita salud de procesos, puertos abiertos, conexiones salientes de spam (puerto 25),
consumo de CPU/RAM, inodos/disco y servicios esenciales para descartar anomalías
que impacten o deriven de incidentes de seguridad.
Incluye sección de evidencia con líneas completas listas para Iris.
"""

from __future__ import print_function, absolute_import, division, unicode_literals

import argparse
import gzip
import zlib
import glob
import contextlib
import bz2
import collections
import io
import itertools
import locale
import tempfile
import time

try:
    import lzma
    if not hasattr(lzma, 'open'):
        lzma = None
except ImportError:
    lzma = None
import os
import platform
import re
import subprocess
import sys

SUSPICIOUS_PROC_PATHS = ['/tmp', '/dev/shm', '/var/tmp', 'c:\\temp', 'c:\\users\\public']
KNOWN_MINER_NAMES = ('xmrig', 'xmrig-proxy', 'minerd', 'kdevtmpfsi', 'kinsing', 'cpuminer', 'xmr-stak')


try:
    prompt = raw_input
    text_type = unicode
except NameError:
    prompt = input
    text_type = str


SECRET_KEY = (
    r'(?:[\w.-]*[_.-])?(?:pass(?:word|wd|phrase)?|pwd|'
    r'access[_-]?token|refresh[_-]?token|token|secret|api[_-]?key|'
    r'client[_-]?secret|authorization|set-cookie|cookie|credentials?|'
    r'private[_-]?key|access[_-]?key|auth[_-]?token|encodedcommand|session[_-]?id|signature|dsn)'
)
SECRET_VALUE = r'''"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s&;,"'<>]+'''
SECRET_ASSIGN = re.compile(
    r'(?i)(?<![\w.-])((?:--?)?' + SECRET_KEY +
    r'["\']?[ \t]*(?:=|:|%3[dDaA])[ \t]*|(?<!\w)--?' +
    SECRET_KEY + r'[ \t]+)(?:' + SECRET_VALUE + r')'
)


def redact(line):
    line = re.sub(r'(?i)(\b(?:authorization|proxy-authorization)["\']?\s*[:=]\s*["\']?)'
                  r'(?:basic|bearer)\s+[^\s"\',;]+', r'\1[REDACTED]', line)
    line = re.sub(r'(?i)(\b(?:set-cookie|cookie):[ \t]*)[^\r\n]+',
                  r'\1[REDACTED]', line)
    line = SECRET_ASSIGN.sub(r'\1[REDACTED]', line)
    line = re.sub(r'(?i)(\b(?:bearer|basic)[ \t]+)[a-z0-9._/+~-]{12,}=*',
                  r'\1[REDACTED]', line)
    line = re.sub(r'(?i)\bcpsess\d+\b', 'cpsess[REDACTED]', line)
    line = re.sub(r'(?i)([a-z][a-z0-9+.-]*://)[^/\s@"\']+@',
                  r'\1[REDACTED]@', line)
    line = re.sub(r'(?i)(\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*?'
                  r'\s[-/](?:e|enc|encodedcommand)\s+)(?:' + SECRET_VALUE + r')',
                  r'\1[REDACTED]', line)
    return line


def as_text(value):
    if isinstance(value, text_type):
        return value
    return value.decode('utf-8', 'replace')


def report(tool, title, findings, evidence):
    lines = ['IRIS SOC Abuse Sync', 'Fuente o herramienta de investigación', tool,
             '', 'Título/resumen de consulta', title, '', 'Hallazgos principales']
    lines.extend(findings)
    lines.extend(['', 'Detalles forenses y evidencia'])
    lines.extend(evidence)
    return u'\n'.join(redact(as_text(line)) for line in lines) + u'\n'


def emit(content, output=None):
    if output:
        try:
            with io.open(output, 'w', encoding='utf-8', newline='') as stream:
                stream.write(content)
            return
        except (IOError, OSError) as exc:
            message = redact(u'Error al guardar el reporte (%s)\n' % as_text(str(exc)))
            sys.stderr.write(message.encode('utf-8') if sys.version_info[0] == 2 else message)
    if sys.version_info[0] == 2:
        sys.stdout.write(content.encode('utf-8'))
    elif hasattr(sys.stdout, 'buffer'):
        sys.stdout.flush()
        sys.stdout.buffer.write(content.encode('utf-8'))
    else:
        sys.stdout.write(content)

def run_command(command, timeout=8, encoding=None, env=None):
    """Devuelve código, stdout y stderr. -1 indica fallo de ejecución."""
    encoding = encoding or locale.getpreferredencoding(False) or 'utf-8'
    try:
        with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
            process = subprocess.Popen(command, stdout=stdout, stderr=stderr, env=env)
            clock = getattr(time, 'monotonic', time.time)
            deadline = clock() + timeout
            while process.poll() is None and clock() < deadline:
                time.sleep(0.03)
            if process.poll() is None:
                try:
                    process.kill()
                except OSError:
                    if process.poll() is None:
                        raise
                process.wait()
                return -1, '', 'Tiempo de espera agotado'
            stdout.seek(0)
            stderr.seek(0)
            return (process.returncode, stdout.read().decode(encoding, 'replace'),
                    stderr.read().decode(encoding, 'replace'))
    except (IOError, OSError) as exc:
        return -1, '', as_text(str(exc))

def ip_key(value):
    """Normaliza literales IP. Python 2 en Windows puede carecer de inet_pton."""
    if not value:
        return None
    value = value.strip()
    if ':' not in value:
        octets = value.split('.')
        if len(octets) != 4 or any(not re.match(r'^(?:0|[1-9][0-9]{0,2})\Z', n)
                                  or int(n) > 255 for n in octets):
            return None
        return 4, tuple(int(n) for n in octets)
    if '.' in value:
        prefix, tail = value.rsplit(':', 1)
        ipv4 = ip_key(tail)
        if not ipv4:
            return None
        a, b, c, d = ipv4[1]
        value = '%s:%x:%x' % (prefix, a * 256 + b, c * 256 + d)
    if '::' in value:
        left, right = value.split('::', 1)
        left = left.split(':') if left else []
        right = right.split(':') if right else []
        missing = 8 - len(left) - len(right)
        if missing < 1:
            return None
        groups = left + ['0'] * missing + right
    else:
        groups = value.split(':')
    if len(groups) != 8 or any(not re.match(r'^[0-9a-fA-F]{1,4}\Z', g) for g in groups):
        return None
    return 6, tuple(int(g, 16) for g in groups)

def address_fields(peer, forwarded):
    connection = peer if ip_key(peer) else None
    chain = [item.strip() for item in forwarded.split(',')] if forwarded else []
    valid_chain = bool(chain) and all(ip_key(item) is not None for item in chain)
    return {'connection_ip': connection,
            'proxy_ips': chain[1:] if valid_chain else [],
            'origin_ip': chain[0] if valid_chain else connection}


def address_summary(addresses):
    return ('connection_ip=%s proxy_ips=%s origin_ip=%s' %
            (addresses['connection_ip'] or '-', ','.join(addresses['proxy_ips']) or '-',
             addresses['origin_ip'] or '-'))


def forwarded_header(line):
    match = re.search(r'(?i)\b(?:x-forwarded-for|xff)["\']?\s*[:=]\s*'
                      r'(?:"([^"]*)"|\[([^\]]*)\]|([^\s,;"]+(?:[ \t]*,[ \t]*[^\s,;"]*)*))',
                      line)
    return next((value for value in match.groups() if value is not None), '') if match else ''


ROTATED_SUFFIX = re.compile(
    r'^(?:(?:[.-](?:\d+|[A-Za-z]{3})(?:[-_.]\d+)*|\.old|\.bak))?(?:\.(?:gz|bz2|xz))?$',
    re.I
)


def log_paths(patterns, errors, seen=None, include_rotations=False):
    seen = set() if seen is None else seen
    for pattern in patterns:
        literal = not glob.has_magic(pattern)
        if literal and include_rotations:
            matches = [path for path in glob.glob(pattern + '*')
                       if ROTATED_SUFFIX.match(path[len(pattern):])]
        else:
            matches = glob.glob(pattern)
        if not matches and literal:
            errors.append('%s: sin archivos' % pattern)
        for path in sorted(matches):
            if path.lower().endswith('.offset') or os.path.isdir(path):
                continue
            key = os.path.normcase(os.path.realpath(path))
            if key in seen:
                continue
            if not os.path.isfile(path):
                errors.append('%s: no es un archivo regular accesible' % path)
                continue
            seen.add(key)
            yield path


@contextlib.contextmanager
def open_log(path):
    suffix = path.lower().rsplit('.', 1)[-1]
    if suffix == 'xz' and lzma is None:
        # Python 2.7 no incluye lzma. xz es un ejecutable opcional, sin shell.
        with tempfile.TemporaryFile() as errors:
            with io.open(path, 'rb') as source:
                process = subprocess.Popen(['xz', '-dc'], stdin=source,
                                           stdout=subprocess.PIPE, stderr=errors)
            try:
                yield (as_text(line) for line in process.stdout)
                for _ in process.stdout:
                    pass
                if process.wait():
                    errors.seek(0)
                    raise IOError(as_text(errors.read()))
            finally:
                process.stdout.close()
                if process.poll() is None:
                    process.kill()
                process.wait()
        return
    openers = {'gz': gzip.open, 'bz2': bz2.BZ2File}
    if lzma is not None:
        openers['xz'] = lzma.open
    with contextlib.closing(openers.get(suffix, io.open)(path, 'rb')) as stream:
        yield (as_text(line) for line in stream)


def is_windows():
    return platform.system() == 'Windows'


def detect_server_type():
    if is_windows():
        return 'windows'
    if os.path.isdir('/usr/local/cpanel'):
        return 'cpanel'
    if os.path.isdir('/usr/local/directadmin'):
        return 'directadmin'
    return 'generic'


def prompt_server_type():
    detected = detect_server_type()
    print("=" * 70)
    print("  09. Service Health & Exposure Check — Selección de Servidor")
    print("=" * 70)
    if detected != 'generic':
        print("[*] Servidor detectado automáticamente: %s" % detected.upper())
        choice = prompt("¿Deseas continuar con '%s'? [S/n]: " % detected).strip().lower()
        if choice in ('', 's', 'si', 'y', 'yes'):
            return detected

    while True:
        print("\nSelecciona el entorno:")
        print("  1) cPanel / WHM")
        print("  2) DirectAdmin")
        print("  3) Linux Genérico")
        print("  4) Windows Server")
        sel = prompt("Opción [1-4]: ").strip()
        if sel == '1':
            return 'cpanel'
        elif sel == '2':
            return 'directadmin'
        elif sel == '3':
            return 'generic'
        elif sel == '4':
            return 'windows'
        print("[!] Opción inválida. Intenta nuevamente.")


def run_cmd(cmd_list, timeout=8):
    environment = os.environ.copy()
    if not is_windows():
        environment['LC_ALL'] = 'C'
    return run_command(cmd_list, timeout, env=environment)


def collect_command(command, evidence, errors, timeout=8):
    code, stdout, stderr = run_cmd(command, timeout)
    evidence.extend(['', ' '.join(command)])
    evidence.extend(stdout.splitlines())
    if code:
        errors.append('%s: código %s' % (' '.join(command), code))
    if stderr:
        evidence.append('stderr')
        evidence.extend(stderr.splitlines())
    return stdout if code == 0 else None


def get_disk_health(evidence, errors):
    alerts = []
    if is_windows():
        output = collect_command(['wmic', 'logicaldisk', 'get', 'Caption,FreeSpace,Size'],
                                 evidence, errors)
        drives = re.findall(r'^\s*([A-Z]:)\s+(\d+)\s+(\d+)\s*$', output or '', re.M)
        if output is not None and not drives:
            errors.append('Disco: sin métricas de unidades')
        for drive, available, total in drives:
            if int(total) and int(available) * 10 <= int(total):
                alerts.append('Disco %s: %.1f%% utilizado' %
                              (drive, 100 * (1 - int(available) / int(total))))
        return alerts
    for label, flag in (('Disco', '-h'), ('Inodos', '-i')):
        output = collect_command(['df', '-P', flag], evidence, errors)
        metrics = re.findall(r'(\d+)%[ \t]+([^\r\n]+)', output or '')
        if output is not None and not metrics:
            errors.append('%s: sin métricas' % label)
        for percent, mount in metrics:
            if int(percent) >= 90:
                alerts.append('%s: %s%% utilizado en %s' % (label, percent, mount))
    return alerts


def get_system_load(evidence, errors):
    load = 'N/D'
    if hasattr(os, 'getloadavg'):
        try:
            load = '%.2f, %.2f, %.2f (1, 5, 15 min)' % os.getloadavg()
        except OSError:
            pass
    if is_windows():
        output = collect_command(['wmic', 'OS', 'get',
                                  'FreePhysicalMemory,TotalVisibleMemorySize', '/value'],
                                 evidence, errors)
        if output is None or not re.search(r'FreePhysicalMemory=\d+', output):
            script = ("Get-CimInstance Win32_OperatingSystem | ForEach-Object { "
                      "'FreePhysicalMemory=' + $_.FreePhysicalMemory; "
                      "'TotalVisibleMemorySize=' + $_.TotalVisibleMemorySize }")
            powershell = ['powershell', '-NoProfile', '-NonInteractive', '-Command', script]
            code, output, stderr = run_cmd(powershell)
            evidence.extend(['', 'Memoria física | Get-CimInstance Win32_OperatingSystem'])
            evidence.extend(output.splitlines())
            if stderr:
                evidence.extend(['stderr'] + stderr.splitlines())
            if code:
                errors.append('Get-CimInstance: código %s' % code)
                output = None
        values = dict(re.findall(r'(\w+)=(\d+)', output or ''))
        available = int(values.get('FreePhysicalMemory', 0))
        total = int(values.get('TotalVisibleMemorySize', 0))
    else:
        output = collect_command(['free', '-k'], evidence, errors)
        match = re.search(r'^Mem:\s+([0-9 \t]+)', output or '', re.M)
        fields = list(map(int, match.group(1).split())) if match else []
        total = fields[0] if len(fields) >= 3 else 0
        legacy = re.search(r'^-/\+ buffers/cache:\s+\d+\s+(\d+)', output or '', re.M)
        available = (int(legacy.group(1)) if legacy else fields[5] if len(fields) >= 6
                     else fields[2] if len(fields) >= 3 else 0)
    if total <= 0 or not 0 <= available <= total or (
            is_windows() and 'FreePhysicalMemory' not in values):
        errors.append('Memoria: métricas de memoria física no disponibles')
        return load, None
    return load, (total, available)


def redact_process(command_line):
    command_line = redact(command_line)
    command_line = re.sub(r'(?i)(\b(?:mysql|mariadb)(?:dump)?(?:\.exe)?\b[^\r\n]*?\s-p)'
                          r'(?![a-z]+\b=)(?:' + SECRET_VALUE + r')',
                          r'\1[REDACTED]', command_line)
    command_line = re.sub(r'(?i)(\b(?:curl|wget|sshpass)(?:\.exe)?\b[^\r\n]*?'
                          r'\s(?:-u|-p|--user|--proxy-user)(?:[ \t]+|=)?)(?:' +
                          SECRET_VALUE + r')', r'\1[REDACTED]', command_line)
    return command_line


def get_running_processes(check_miners, evidence, errors):
    command = ['tasklist', '/fo', 'CSV', '/nh'] if is_windows() else ['ps', 'auxww', '--sort=-%cpu']
    code, output, stderr = run_cmd(command)
    evidence.extend(['', 'Procesos | ' + ' '.join(command)])
    if code:
        errors.append('Procesos: código %s' % code)
        if stderr:
            errors.append('Procesos: %s' % stderr)
        return [], []
    lines = output.splitlines()
    safe_lines = [redact_process(line) for line in lines]
    evidence.extend(safe_lines[:15])
    if not lines:
        errors.append('Procesos: salida vacía')
        return [], []
    alerts = []
    for index, line in enumerate(lines):
        if is_windows():
            executable = line.split('","', 1)[0].strip('"')
            arguments = ''
        else:
            fields = line.split(None, 10)
            if index == 0 or len(fields) != 11:
                continue
            arguments = fields[10]
            executable = arguments.split(None, 1)[0].strip('"')
        name = re.split(r'[/\\]', executable)[-1].lower()
        if name.endswith('.exe'):
            name = name[:-4]
        temporary = any(executable.lower().startswith(path + separator)
                        for path in SUSPICIOUS_PROC_PATHS for separator in ('/', '\\'))
        miner = check_miners and (name in KNOWN_MINER_NAMES or
                                  re.search(r'\bstratum(?:\+tcp|\+ssl)?://', arguments, re.I))
        if temporary or miner:
            alerts.append(safe_lines[index])
    if alerts:
        evidence.extend(['', 'Procesos con indicadores'])
        evidence.extend(alerts[:10])
    return alerts, safe_lines[1:11] if not is_windows() else []


def endpoint(value):
    host, separator, port = value.rpartition(':')
    if not separator or not port.isdigit():
        return None, None
    return host.strip('[]').split('%', 1)[0], int(port)


def parse_socket_line(line, tool):
    fields = line.split()
    if tool == 'ss' and len(fields) >= 5 and fields[1].isdigit() and fields[2].isdigit():
        return fields[0], fields[3], fields[4]
    if tool == 'netstat' and len(fields) >= 6 and fields[0].lower() in ('tcp', 'tcp6'):
        return fields[5], fields[3], fields[4]
    if tool == 'netstat-windows' and len(fields) >= 5 and fields[0].upper() == 'TCP':
        return fields[3], fields[1], fields[2]
    return None


def get_network_exposure(evidence, errors):
    if is_windows():
        tool = 'netstat-windows'
        command = ['netstat', '-ano']
        code, output, stderr = run_cmd(command)
    else:
        tool = 'ss'
        command = ['ss', '-tanp']
        code, output, stderr = run_cmd(command)
        if code:
            tool = 'netstat'
            command = ['netstat', '-tanp']
            code, output, stderr = run_cmd(command)
    if code:
        errors.append(u'%s: código %s %s' % (tool, code, stderr))
        return [], [], collections.Counter()
    ports, smtp = [], []
    peers = collections.Counter()
    if stderr:
        evidence.extend(['', '%s | stderr' % tool] + stderr.splitlines())
    for line in output.splitlines():
        fields = parse_socket_line(line, tool)
        if not fields:
            continue
        state, local, remote = fields
        _, local_port = endpoint(local)
        host, remote_port = endpoint(remote)
        if (state in (u'LISTEN', u'LISTENING') or
                tool == 'netstat-windows' and remote_port == 0 and host in ('0.0.0.0', '::')):
            ports.append(line)
        if state not in (u'ESTAB', u'ESTABLISHED', u'ESTABLECIDO', u'HERGESTELLT', u'ÉTABLI'):
            continue
        key = ip_key(host)
        if key and key != ip_key('::1') and not (key[0] == 4 and key[1][0] == 127):
            peers[host] += 1
        if remote_port == 25 and local_port is not None and local_port != 25:
            smtp.append(line)
    # Recuperar listeners UDP sin confundirlos con conexiones SMTP.
    if tool == 'ss':
        udp_command = ['ss', '-lunp']
    elif tool == 'netstat':
        udp_command = ['netstat', '-lunp']
    else:
        udp_command = None
        ports.extend(line for line in output.splitlines() if line.lstrip().startswith('UDP '))
    if udp_command:
        udp = collect_command(udp_command, evidence, errors)
        if udp is not None:
            ports.extend(udp.splitlines()[1:])
    for label, lines in (('Sockets en escucha', ports), ('SMTP con puerto remoto 25', smtp)):
        evidence.extend(['', '%s | %s' % (' '.join(command), label)])
        evidence.extend(lines[:15])
    return ports, smtp, peers


def check_essential_services(server_type, evidence):
    profiles = {
        'cpanel': 'httpd nginx exim dovecot mysqld named cpanel crond csf',
        'directadmin': 'directadmin httpd nginx exim dovecot mysqld named crond csf',
        'windows': 'W3SVC MSSQLSERVER SMTPSVC WinDefend',
        'generic': 'apache2 httpd nginx postfix exim4 dovecot mariadb mysql ssh',
    }
    states = {}
    evidence.extend(['', 'Estado de servicios | %s' % ('sc.exe' if is_windows() else 'systemctl')])
    windows_states = dict(enumerate(('STOPPED', 'START_PENDING', 'STOP_PENDING', 'RUNNING',
                                     'CONTINUE_PENDING', 'PAUSE_PENDING', 'PAUSED'), 1))
    for service in profiles[server_type].split():
        command = ['sc.exe', 'query', service] if is_windows() else ['systemctl', 'is-active', service]
        code, stdout, stderr = run_cmd(command)
        state = 'DESCONOCIDO (código %s)' % code
        if is_windows() and code == 0:
            match = re.search(r'^\s*[^:\r\n]+:\s+([1-7])\s+(?:STOPPED|RUNNING|[A-Z]+_PENDING|PAUSED)\s*$', stdout, re.M)
            if match:
                state = windows_states[int(match.group(1))]
        elif not is_windows():
            value = stdout.strip()
            if code == 0 and value:
                state = value
            elif code in (3, 4) and not stderr.strip():
                state = value or 'inactive'
            if (code == 0 and value == 'active' or code == 3 and
                    value in ('inactive', 'failed', 'activating', 'deactivating', 'maintenance')):
                state = value
            elif code == 4 and value == 'unknown':
                state = 'NO ENCONTRADO'
        states[service] = state
        evidence.append('%s | código %s' % (' '.join(command), code))
        evidence.extend(stdout.splitlines())
        if stderr:
            evidence.append('stderr')
            evidence.extend(stderr.splitlines())
    return states



def append_log_evidence(paths, findings, evidence, limit):
    if not paths or limit == 0:
        return
    errors = []
    for path in log_paths([item.strip() for item in paths.split(',') if item.strip()],
                          errors, include_rotations=True):
        evidence.extend(['', 'Log | %s' % path])
        try:
            with open_log(path) as stream:
                for line in itertools.islice(stream, limit):
                    raw = line.rstrip('\r\n')
                    evidence.append(raw)
                    forwarded = forwarded_header(raw)
                    if forwarded:
                        first = raw.split(None, 1)
                        addresses = address_fields(first[0] if first else None, forwarded)
                        if addresses['origin_ip']:
                            findings.append('%s | XFF declarado | %s' %
                                            (path, address_summary(addresses)))
        except (IOError, OSError, EOFError, ValueError, zlib.error,
                lzma.LZMAError if lzma is not None else IOError) as exc:
            errors.append('%s: %s' % (path, as_text(str(exc))))
    evidence.extend('Lectura: %s' % error for error in errors)


def main():
    epilog = (
        "Ejemplos de ejecución directa en terminal (One-liner):\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/09_service_health_check.py) --server cpanel\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/09_service_health_check.py) --server directadmin\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/09_service_health_check.py) --check-miners\n"
    )
    parser = argparse.ArgumentParser(
        description='09. Service Health & Exposure Check — Diagnóstico de Procesos, Red, Puertos y Salud Operativa',
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--server', choices=['cpanel', 'directadmin', 'generic', 'windows', 'auto'], default='auto')
    parser.add_argument('--check-miners', action='store_true', help='Escanear procesos en búsqueda de crypto-miners')
    parser.add_argument('--log-files', help='Logs complementarios separados por coma')
    parser.add_argument('--max-log-lines', type=int, default=15, help='Máximo por log complementario')
    parser.add_argument('--output', help='Ruta para guardar el reporte')
    parser.add_argument('--interactive', action='store_true', help='Modo interactivo')

    if len(sys.argv) == 1 and sys.stdin.isatty():
        print("=" * 70)
        print("  09. Service Health & Exposure Check — Asistente de Inicio")
        print("=" * 70)
        print("Selecciona cómo deseas ejecutar:")
        print("  1) Asistente interactivo guiado (Paso a paso) [Recomendado]")
        print("  2) Auditoría rápida con valores por defecto")
        print("  3) Ver ayuda completa y opciones de comando (--help)")
        opt = prompt("Opción [1-3, def: 1]: ").strip()
        if opt == '3':
            parser.print_help()
            sys.exit(0)
        elif opt == '1' or opt == '':
            sys.argv.append('--interactive')

    args = parser.parse_args()
    if args.max_log_lines < 0:
        parser.error('El límite de líneas debe ser no negativo')

    server = args.server
    if args.interactive or server == 'auto':
        detected = detect_server_type()
        if args.interactive:
            server = prompt_server_type()
        else:
            server = detected

    evidence, errors = [], []
    load, memory = get_system_load(evidence, errors)
    alerts = get_disk_health(evidence, errors)
    processes, top = get_running_processes(args.check_miners, evidence, errors)
    ports, smtp, peers = get_network_exposure(evidence, errors)
    states = check_essential_services(server, evidence)
    findings = ['Carga (load average): %s' % load,
                'Sockets en escucha: %d | Conexiones con puerto remoto 25: %d' %
                (len(ports), len(smtp)),
                'Procesos con indicadores: %d | Detección de mineros: %s' %
                (len(processes), 'activada' if args.check_miners else 'desactivada')]
    if memory:
        total, available = memory
        percent = 100 * available / total
        findings.append('Memoria disponible: %.1f%% (%d KiB de %d KiB)' %
                        (percent, available, total))
        if percent <= 10:
            alerts.append('Memoria disponible igual o inferior al 10%')
    findings.extend(alerts)
    if top:
        evidence.extend(['', 'Procesos | muestra ordenada por CPU'])
        evidence.extend(top[:7])
    findings.extend('%s: %s' % (service, state) for service, state in sorted(states.items()))
    findings.extend('IP remota %s: %d conexiones' % pair for pair in peers.most_common(10))
    if server in ('cpanel', 'directadmin'):
        queue = collect_command(['exim', '-bpc'], evidence, errors)
        if queue is not None and queue.strip().isdigit():
            findings.append('Correos en cola Exim: %s' % queue.strip())
    findings.extend('Comprobación incompleta: %s' % item for item in errors)
    append_log_evidence(args.log_files, findings, evidence, args.max_log_lines)
    emit(report('09. Service Health & Exposure Check', '%s | %s' %
                (server, platform.system()), findings, evidence), args.output)


if __name__ == '__main__':
    main()
