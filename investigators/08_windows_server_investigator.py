#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
08. Windows Server Investigator
Plataformas: Windows Server (ejecución directa) o Linux/macOS (análisis de logs exportados)
Uso:
  # En Windows Server directo:
  python 08_windows_server_investigator.py
  python 08_windows_server_investigator.py --iis-dir "C:\\inetpub\\logs\\LogFiles\\W3SVC1" --rdp-check
  python 08_windows_server_investigator.py --days 3

  # En Linux analizando logs IIS exportados:
  python3 08_windows_server_investigator.py --mode offline --iis-dir /ruta/a/W3SVC1 --days 3

Investiga peticiones IIS a archivos sospechosos (.aspx, webshells, POST),
analiza eventos de Windows (Logon RDP 4624/4625, creación de usuarios 4720, servicios 7045),
sesiones RDP activas, tareas programadas sospechosas y actividad SMTP en Windows.
Incluye sección de evidencia con líneas de log completas listas para Iris.
"""

from __future__ import print_function, absolute_import, division

import argparse
import gzip
import zlib
import contextlib
import bz2
import collections
import csv
import datetime as dt
import glob
import io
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

try:
    from urllib.parse import unquote
except ImportError:
    from urllib import unquote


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


ROTATED_SUFFIX = re.compile(
    r'^(?:(?:[.-](?:\d+|[A-Za-z]{3})(?:[-_.]\d+)*|\.old|\.bak))?(?:\.(?:gz|bz2|xz))?$',
    re.I
)


def utc_now():
    if hasattr(dt, 'timezone'):
        return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    return dt.datetime.utcnow()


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


def is_running_on_windows():
    return platform.system() == 'Windows'


def parse_w3c_iis_line(line, field_names):
    if not field_names or line.startswith('#'):
        return None
    parts = line.split()
    if len(parts) != len(field_names):
        return None
    return dict(zip(field_names, parts))


def suspicious_iis_path(uri):
    name = re.split(r'[/\\]', unquote(uri).split('?', 1)[0])[-1].lower()
    stem, ext = os.path.splitext(name)
    return (ext in ('.aspx', '.ashx', '.asmx', '.asp', '.php', '.jsp')
            and stem in ('cmd', 'shell', 'webshell', 'antak', 'chopper',
                         'b374k', 'wso', 'alfa', 'backdoor'))


def analyze_iis_logs(iis_dirs, since_dt, target_ip=None, target_status=None,
                     until_dt=None, xff_fields=None):
    """Fechas de entrada y registros W3C en UTC, con límites inclusivos."""
    until_dt = utc_now() if until_dt is None else until_dt
    target = ip_key(target_ip)
    if target_ip and target is None:
        raise ValueError('IP inválida')
    if xff_fields is None:
        xff_fields = ('cs(x-forwarded-for)', 'x-forwarded-for', 'cs(xff)')
    results = {key: collections.Counter() for key in
               ('ips', 'uris', 'posts', 'statuses', 'suspicious', 'addresses')}
    errors = results['errors'] = []
    results['raw'] = collections.OrderedDict()
    patterns = []
    for directory in iis_dirs:
        if os.path.isdir(directory):
            patterns.extend(os.path.join(directory, pattern) for pattern in
                            ('*.log', '*.log.*', '*.log-*', 'W3SVC*/*.log',
                             'W3SVC*/*.log.*', 'W3SVC*/*.log-*'))
        else:
            patterns.append(directory)
    for path in log_paths(patterns, errors, include_rotations=True):
        if not any(os.path.normcase(path) == os.path.normcase(source) for source in iis_dirs):
            name = os.path.basename(path)
            match = re.search(r'(?i)\.log(.*)$', name)
            if not match or not ROTATED_SUFFIX.match(match.group(1)):
                continue
        columns = []
        try:
            with open_log(path) as stream:
                for line in stream:
                    raw = line.rstrip('\r\n')
                    content = raw.lstrip(u'\ufeff') if isinstance(raw, text_type) else raw
                    if content.lower().startswith('#fields:'):
                        columns = content.split()[1:]
                        columns = [column.lower() for column in columns]
                        continue
                    record = parse_w3c_iis_line(raw, columns)
                    if not record:
                        continue
                    try:
                        stamp = dt.datetime.strptime('%s %s' % (record.get('date', ''),
                                                                 record.get('time', '')),
                                                     '%Y-%m-%d %H:%M:%S')
                    except ValueError:
                        continue
                    if not since_dt <= stamp <= until_dt:
                        continue
                    forwarded = next((record[name] for name in xff_fields
                                      if record.get(name) not in (None, '-')), '')
                    addresses = address_fields(record.get('c-ip'), unquote(forwarded).replace('+', ' '))
                    candidates = [addresses['connection_ip'], addresses['origin_ip']] + addresses['proxy_ips']
                    if target and not any(ip_key(value) == target for value in candidates):
                        continue
                    status = record.get('sc-status', '-')
                    if target_status is not None and status != str(target_status):
                        continue
                    method = record.get('cs-method', '-')
                    uri = record.get('cs-uri-stem', '-')
                    results['ips'][addresses['connection_ip'] or '-'] += 1
                    results['addresses'][address_summary(addresses)] += 1
                    results['uris'][uri] += 1
                    results['statuses'][status] += 1
                    if method == 'POST':
                        results['posts'][uri] += 1
                    suspicious = suspicious_iis_path(uri)
                    if suspicious:
                        results['suspicious']['%s %s (%s)' % (method, uri, status)] += 1
                    sample = results['raw'].setdefault(path, [])
                    if len(sample) < 15:
                        sample.append((suspicious or method == 'POST' or status.startswith('5'), raw))
                    elif suspicious or method == 'POST' or status.startswith('5'):
                        index = next((index for index, row in enumerate(sample) if not row[0]), None)
                        if index is not None:
                            sample.pop(index)
                            sample.append((True, raw))
        except (IOError, OSError, EOFError, ValueError, zlib.error,
                lzma.LZMAError if lzma is not None else IOError) as exc:
            errors.append('%s: %s' % (path, as_text(str(exc))))
    return results


def query_windows_events(since, until):
    script = r"""
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding
$ErrorActionPreference = 'Stop'
$c = @{4624=0;4625=0}
$n = 0
try {
    Get-WinEvent -FilterHashtable @{
        LogName='Security'; Id=4624,4625
        StartTime=[datetime]::Parse('%s').ToLocalTime()
        EndTime=[datetime]::Parse('%s').ToLocalTime()
    } | ForEach-Object {
        $c[$_.Id]++
        if ($n -lt 10) { $_.ToXml(); $n++ }
    }
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw }
}
'IRIS_COUNTS {0} {1}' -f $c[4624],$c[4625]
""" % (since.isoformat() + 'Z', until.isoformat() + 'Z')
    code, stdout, stderr = run_command(
        ['powershell', '-NoProfile', '-NonInteractive', '-Command', script], 60, 'utf-8')
    lines = stdout.splitlines()
    counts = re.match(r'^IRIS_COUNTS (\d+) (\d+)$', lines[-1]) if lines else None
    if code or not counts:
        return {}, lines, stderr or 'Consulta de Security incompleta (código %s)' % code
    return dict(zip((4624, 4625), map(int, counts.groups()))), lines[:-1], stderr


def windows_oem_encoding():
    try:
        import ctypes
        page = ctypes.windll.kernel32.GetOEMCP()
        return 'utf-8' if page == 65001 else 'cp%d' % page
    except (AttributeError, OSError):
        return locale.getpreferredencoding(False)


def get_rdp_sessions():
    code, stdout, stderr = run_command(['qwinsta'], timeout=5, encoding=windows_oem_encoding())
    if code:
        return [], stderr or 'qwinsta terminó con código %s' % code
    # ID y posición son independientes del idioma de los encabezados y estados.
    sessions = [line for line in stdout.splitlines()[1:]
                if re.search(r'(?:^|\s)\d+\s+\S+', line)]
    return sessions, stderr


def get_scheduled_tasks():
    code, stdout, stderr = run_command(
        ['schtasks', '/query', '/fo', 'CSV', '/v', '/nh'], timeout=20, encoding=windows_oem_encoding())
    if code:
        return [], [], stderr or 'schtasks terminó con código %s' % code
    lines = stdout.splitlines(True)
    source = [line.encode('utf-8') for line in lines] if sys.version_info[0] == 2 else lines
    reader = csv.reader(source)
    tasks, samples = [], []
    start = 0
    try:
        for row in reader:
            end = reader.line_num
            raw = ''.join(lines[start:end]).rstrip('\r\n')
            start = end
            if len(row) > 8 and re.search(
                    r'\b(?:powershell|cmd|wscript|cscript)(?:\.exe)?\b|'
                    r'\.(?:vbs|bat|ps1)\b|[\\/](?:temp|public)[\\/]', as_text(row[8]), re.I):
                tasks.append(as_text(row[1]))
                if len(samples) < 5:
                    samples.append(raw)
    except csv.Error as exc:
        return tasks, samples, 'CSV de schtasks inválido (%s)' % exc
    return tasks, samples, stderr


def main():
    epilog = (
        "Ejemplos de ejecución directa en terminal (One-liner):\n"
        "  python 08_windows_server_investigator.py --days 3\n"
        "  python 08_windows_server_investigator.py --ip 198.51.100.5\n"
        "  python3 08_windows_server_investigator.py --mode offline --iis-dir /ruta/a/W3SVC1\n"
    )
    parser = argparse.ArgumentParser(
        description='08. Windows Server Investigator — Auditoría de IIS, RDP, Eventos y Persistencia en Windows',
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--mode', choices=['live', 'offline', 'auto'], default='auto',
                        help='live (ejecución directa en Windows) u offline (análisis de logs en Linux/macOS)')
    parser.add_argument('--iis-dir', help='Directorio de logs IIS W3C (def: C:\\inetpub\\logs\\LogFiles\\W3SVC*)')
    parser.add_argument('--ip', help='Filtrar peticiones por IP cliente')
    parser.add_argument('--status', help='Filtrar por sc-status')
    parser.add_argument('--xff-field', action='append',
                        help='Columna W3C que contiene XFF (repetible, en orden de prioridad)')
    parser.add_argument('--no-xff', action='store_true', help='Ignorar XFF en IIS')
    parser.add_argument('--days', type=int, default=3, help='Días hacia atrás a investigar (def: 3)')
    parser.add_argument('--output', help='Ruta para guardar el reporte')
    parser.add_argument('--rdp-check', action='store_true', help='Auditar sesiones RDP en modo live')
    parser.add_argument('--interactive', action='store_true', help='Modo interactivo')

    if len(sys.argv) == 1 and sys.stdin.isatty():
        print("=" * 70)
        print("  08. Windows Server Investigator — Asistente de Inicio")
        print("=" * 70)
        print("Selecciona cómo deseas ejecutar:")
        print("  1) Asistente interactivo guiado (Paso a paso) [Recomendado]")
        print("  2) Ver ayuda completa y opciones de comando (--help)")
        opt = prompt("Opción [1-2, def: 1]: ").strip()
        if opt == '2':
            parser.print_help()
            sys.exit(0)
        else:
            sys.argv.append('--interactive')

    args = parser.parse_args()

    mode = args.mode
    if mode == 'auto':
        mode = 'live' if is_running_on_windows() else 'offline'

    if args.days < 0 or (args.ip and not ip_key(args.ip)):
        parser.error('Se requiere una IP válida y un número de días no negativo')
    if args.status is not None and not re.match(r'^[1-5][0-9]{2}\Z', args.status):
        parser.error('--status requiere un código HTTP de tres dígitos')
    if mode == 'live' and not is_running_on_windows():
        parser.error('El modo live requiere Windows')
    if args.rdp_check and mode != 'live':
        parser.error('--rdp-check requiere el modo live de Windows')
    now = utc_now()
    since = now - dt.timedelta(days=args.days)
    if args.iis_dir:
        paths = [args.iis_dir]
    elif is_running_on_windows():
        paths = [r'C:\inetpub\logs\LogFiles']
    else:
        paths = glob.glob('./W3SVC*') or (['./iis_logs'] if os.path.isdir('./iis_logs') else ['./'])
    xff_fields = [] if args.no_xff else ([name.lower() for name in args.xff_field]
                                         if args.xff_field else None)
    iis = analyze_iis_logs(paths, since, args.ip, args.status, now, xff_fields)
    findings = ['Modo: %s | Plataforma: %s' % (mode, platform.system()),
                'Peticiones IIS: %d' % sum(iis['statuses'].values())]
    evidence = []
    for title, key in (('Direcciones IIS (XFF declarado por el cliente o proxy)', 'addresses'),
                       ('Recursos IIS', 'uris'), ('POST IIS', 'posts'),
                       ('Estados HTTP', 'statuses'), ('Rutas sospechosas IIS', 'suspicious')):
        findings.append(title)
        findings.extend('%d | %s' % (count, item) for item, count in iis[key].most_common(15))
    for path, records in iis['raw'].items():
        evidence.extend(['', 'IIS W3C | %s' % path])
        evidence.extend(raw for _, raw in records)
    evidence.extend('Lectura IIS: %s' % error for error in iis['errors'])
    if mode == 'live':
        counts, events, diagnostic = query_windows_events(since, now)
        if counts:
            findings.append('Security 4624: %d | Security 4625: %d' % (counts[4624], counts[4625]))
        evidence.extend(['', 'Windows Security | Get-WinEvent'])
        evidence.extend(events)
        if diagnostic:
            evidence.append('Diagnóstico: %s' % diagnostic)
        if args.rdp_check:
            sessions, diagnostic = get_rdp_sessions()
            findings.append('Sesiones enumeradas por qwinsta: %s' %
                            (len(sessions) if not diagnostic else 'consulta incompleta'))
            evidence.extend(['', 'Sesiones de Terminal Services | qwinsta'])
            evidence.extend(sessions)
            if diagnostic:
                evidence.append('Diagnóstico: %s' % diagnostic)
        tasks, raw_tasks, diagnostic = get_scheduled_tasks()
        findings.extend('Tarea con acción que requiere revisión: %s' % task for task in tasks)
        evidence.extend(['', 'Tareas programadas | schtasks'])
        evidence.extend(raw_tasks)
        if diagnostic:
            evidence.append('Diagnóstico: %s' % diagnostic)
    title = 'IIS y Windows | %s a %s UTC | IP: %s | estado: %s' % (
        since, now, args.ip or '-', args.status or '-')
    emit(report('08. Windows Server Investigator', title, findings, evidence), args.output)


if __name__ == '__main__':
    main()
