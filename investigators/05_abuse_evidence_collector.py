#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
05. Abuse Evidence Collector
Plataformas: Multiplataforma (Linux & Windows Server)
Uso:
  python3 05_abuse_evidence_collector.py
  python3 05_abuse_evidence_collector.py --case-id IRIS-9821 --domain cliente.com --abuse-type malware \
      --files /home/cliente/public_html/shell.php --log-files /etc/apache2/logs/domlogs/cliente.com --grep shell.php
  python3 05_abuse_evidence_collector.py --case-id INC-4412 --abuse-type spam --ip 198.51.100.2 \
      --log-files /var/log/exim_mainlog --grep 198.51.100.2

Recolector forense técnico para generar el expediente de evidencia listo para IRIS.
Extrae metadatos del sistema, timestamps (UTC y Local), hashes MD5/SHA256,
permisos, dueños y fragmentos completos de logs como prueba fehaciente.
"""

from __future__ import print_function, absolute_import, division, unicode_literals

import argparse
import collections
import contextlib
import bz2
import datetime as dt
import glob
import gzip
import zlib
import hashlib
import io
import tempfile

try:
    import lzma
    if not hasattr(lzma, 'open'):
        lzma = None
except ImportError:
    lzma = None

try:
    import pwd
except ImportError:
    pwd = None
import os
import platform
import re
import socket
import stat
import subprocess
import sys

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


def contains_ip(line, target):
    for token in re.findall(r'(?<![\w.:%])[0-9a-fA-F:.]+(?![\w.:%])', line):
        if ip_key(token) == target:
            return True
        if token.count(':') == 1:
            host, port = token.split(':')
            if port.isdigit() and ip_key(host) == target:
                return True
    return False


ROTATED_SUFFIX = re.compile(
    r'^(?:(?:[.-](?:\d+|[A-Za-z]{3})(?:[-_.]\d+)*|\.old|\.bak))?(?:\.(?:gz|bz2|xz))?$',
    re.I
)


def utc_now():
    if hasattr(dt, 'timezone'):
        return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    return dt.datetime.utcnow()


def utc_from_timestamp(ts):
    if hasattr(dt, 'timezone'):
        return dt.datetime.fromtimestamp(ts, dt.timezone.utc).replace(tzinfo=None)
    return dt.datetime.utcfromtimestamp(ts)


def log_paths(patterns, errors, seen=None, include_rotations=False):
    seen = set() if seen is None else seen
    for pattern in patterns:
        literal = not glob.has_magic(pattern)
        if literal and include_rotations:
            matches = [path for path in glob.glob(pattern + '*')
                       if ROTATED_SUFFIX.match(path[len(pattern):])]
            parent = os.path.dirname(pattern)
            base = os.path.basename(pattern)
            archive_dir = os.path.join(parent, 'archive')
            if parent and os.path.isdir(archive_dir):
                arch_pat = os.path.join(archive_dir, base)
                matches.extend(path for path in glob.glob(arch_pat + '*')
                               if ROTATED_SUFFIX.match(path[len(arch_pat):]))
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


def get_system_info():
    """Obtiene metadatos del entorno y del servidor."""
    info = {}
    info['hostname'] = socket.gethostname()
    info['os'] = platform.system()
    info['release'] = platform.release()
    info['version'] = platform.version()
    info['architecture'] = platform.machine()
    info['python_version'] = platform.python_version()

    # Intentar obtener IP local
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        info['primary_ip'] = s.getsockname()[0]
        s.close()
    except Exception:
        info['primary_ip'] = '127.0.0.1'

    return info


def hash_file(filepath, expected=None):
    """Abre e identifica el descriptor antes de leerlo."""
    expected = expected if expected is not None else os.lstat(filepath)
    if not stat.S_ISREG(expected.st_mode):
        raise IOError('El objeto no es un archivo regular')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0)
    flags |= getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    descriptor = os.open(filepath, flags)
    with os.fdopen(descriptor, 'rb') as stream:
        actual = os.fstat(stream.fileno())
        if (not stat.S_ISREG(actual.st_mode) or
                (actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino) or
                stat.S_ISLNK(os.lstat(filepath).st_mode)):
            raise IOError('El archivo cambió antes de la lectura')
        digests = (hashlib.md5(), hashlib.sha1(), hashlib.sha256())
        for buffer in iter(lambda: stream.read(65536), b''):
            for digest in digests:
                digest.update(buffer)
    return tuple(digest.hexdigest() for digest in digests)


def get_file_metadata(filepath):
    record = {'path': os.path.abspath(filepath)}
    try:
        st = os.lstat(filepath)
        owner = str(st.st_uid)
        if pwd is not None:
            try:
                owner = pwd.getpwuid(st.st_uid).pw_name
            except KeyError:
                pass
        record.update(size=st.st_size, mode=oct(stat.S_IMODE(st.st_mode)),
                      uid=st.st_uid, owner=owner, mtime=utc_from_timestamp(st.st_mtime),
                      ctime=utc_from_timestamp(st.st_ctime),
                      local_mtime=dt.datetime.fromtimestamp(st.st_mtime),
                      local_ctime=dt.datetime.fromtimestamp(st.st_ctime))
        if stat.S_ISLNK(st.st_mode):
            record['error'] = 'Enlace simbólico registrado mediante lstat'
        elif stat.S_ISREG(st.st_mode):
            record['hashes'] = hash_file(filepath, st)
        else:
            record['error'] = 'Objeto no regular'
    except (IOError, OSError) as exc:
        record['error'] = as_text(str(exc))
    return record


def extract_log_snippets(paths, search_term=None, max_lines=20, ip=None,
                         domain=None, account=None, errors=None, sources=None):
    errors = [] if errors is None else errors
    if max_lines <= 0:
        return []
    terms = [as_text(term).lower() for term in (search_term, domain, account) if term]
    target = ip_key(ip)
    if ip and target is None:
        raise ValueError('IP inválida')
    if search_term and ip_key(search_term):
        terms.remove(as_text(search_term).lower())
        grep_ip = ip_key(search_term)
    else:
        grep_ip = None
    snippets = []
    for path in log_paths(paths, errors, include_rotations=True):
        try:
            with open_log(path) as stream:
                for line in stream:
                    raw = line.rstrip('\r\n')
                    if (not all(term in raw.lower() for term in terms) or
                            (target and not contains_ip(raw, target)) or
                            (grep_ip and not contains_ip(raw, grep_ip))):
                        continue
                    snippets.append(redact(raw))
                    if sources is not None:
                        first = raw.split(None, 1)
                        sources.append((path, address_fields(first[0] if first else None,
                                                              forwarded_header(raw))))
                    if len(snippets) == max_lines:
                        return snippets
        except (IOError, OSError, EOFError, ValueError, zlib.error,
                lzma.LZMAError if lzma is not None else IOError) as exc:
            errors.append('%s: %s' % (path, as_text(str(exc))))
    return snippets


def main():
    epilog = (
        "Ejemplos de ejecución directa en terminal (One-liner):\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/05_abuse_evidence_collector.py) --case-id IRIS-9821 --domain cliente.com --abuse-type malware\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/05_abuse_evidence_collector.py) --case-id INC-4412 --abuse-type spam --ip 198.51.100.2\n"
    )
    parser = argparse.ArgumentParser(
        description='05. Abuse Evidence Collector — Recolector Forense Multiplataforma para Casos IRIS',
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--case-id', default='TICKET-PENDING', help='ID del Caso o Ticket en IRIS')
    parser.add_argument('--abuse-type', choices=['spam', 'phishing', 'malware', 'bruteforce', 'defacement', 'unauthorized_access', 'other'],
                        default='malware', help='Tipo de abuso investigado')
    parser.add_argument('--domain', help='Dominio involucrado en el caso')
    parser.add_argument('--account', help='Cuenta de usuario / hosting involucrada')
    parser.add_argument('--ip', help='Dirección IP sospechosa o atacante')
    parser.add_argument('--files', help='Lista de rutas de archivos sospechosos separadas por coma')
    parser.add_argument('--log-files', help='Rutas de archivos de log separadas por coma')
    parser.add_argument('--grep', help='Término de búsqueda o patrón a extraer de los logs')
    parser.add_argument('--max-lines', type=int, default=25, help='Máximo de líneas de evidencia')
    parser.add_argument('--output', help='Ruta para guardar el reporte (def: evidencia_<case_id>.txt)')
    parser.add_argument('--interactive', action='store_true', help='Modo interactivo')

    if len(sys.argv) == 1 and sys.stdin.isatty():
        print("=" * 70)
        print("  05. Abuse Evidence Collector — Asistente de Inicio")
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

    # Preguntas interactivas si se solicita
    case_id = args.case_id
    abuse_type = args.abuse_type
    domain = args.domain
    account = args.account
    ip_target = args.ip
    files_input = args.files
    log_files_input = args.log_files
    grep_term = args.grep

    if args.interactive and sys.stdin.isatty():
        print("=" * 70)
        print("  05. Abuse Evidence Collector — Recolección Forense para IRIS")
        print("=" * 70)
        c_in = prompt("ID de Caso o Ticket de IRIS [%s]: " % case_id).strip()
        if c_in:
            case_id = c_in
        d_in = prompt("Dominio investigado (ej. victima.com): ").strip()
        if d_in:
            domain = d_in
        a_in = prompt("Usuario / Cuenta de hosting: ").strip()
        if a_in:
            account = a_in
        ip_in = prompt("Dirección IP atacante / origen: ").strip()
        if ip_in:
            ip_target = ip_in
        f_in = prompt("Rutas de archivos sospechosos (separadas por coma): ").strip()
        if f_in:
            files_input = f_in
        lf_in = prompt("Rutas de logs para extraer evidencia (separadas por coma): ").strip()
        if lf_in:
            log_files_input = lf_in
        g_in = prompt("Término de búsqueda para logs (grep): ").strip()
        if g_in:
            grep_term = g_in

    if args.max_lines < 0 or (ip_target and not ip_key(ip_target)):
        parser.error('Se requiere una IP válida y un límite de líneas no negativo')
    now_local = dt.datetime.now()
    info = get_system_info()
    records = [get_file_metadata(path.strip()) for path in (files_input or '').split(',')
               if path.strip()]
    paths = [path.strip() for path in (log_files_input or '').split(',') if path.strip()]
    errors, sources = [], []
    raw_lines = extract_log_snippets(paths, grep_term, args.max_lines, ip_target,
                                     domain, account, errors, sources)
    findings = ['Host: %s (%s) | %s %s' % (info['hostname'], info['primary_ip'],
                                          info['os'], info['release']),
                'Archivos solicitados: %d | Líneas seleccionadas: %d' %
                (len(records), len(raw_lines))]
    evidence = []
    for record in records:
        evidence.append('\nArchivo %s' % record['path'])
        if 'size' in record:
            evidence.append('Bytes: %(size)s | Modo: %(mode)s | UID: %(uid)s | '
                            'Propietario: %(owner)s | mtime UTC/local: %(mtime)s / %(local_mtime)s | '
                            'ctime UTC/local: %(ctime)s / %(local_ctime)s' % record)
        if 'hashes' in record:
            evidence.append('MD5: %s | SHA-1: %s | SHA-256: %s' % record['hashes'])
        if 'error' in record:
            evidence.append('Nota: %s' % record['error'])
    grouped = collections.OrderedDict()
    for (path, addresses), raw in zip(sources, raw_lines):
        grouped.setdefault(path, []).append(raw)
        if addresses['connection_ip'] or addresses['origin_ip']:
            analysis = u'%s | XFF declarado cuando está presente | %s' % (path, address_summary(addresses))
            if analysis not in findings:
                findings.append(analysis)
    for path, lines in grouped.items():
        evidence.extend(['', 'Log %s' % path])
        evidence.extend(lines)
    evidence.extend('Lectura: %s' % error for error in errors)
    if paths and not raw_lines:
        evidence.append('Sin líneas seleccionadas dentro del límite solicitado.')
    target = args.output or 'evidencia_%s_%s.txt' % (
        re.sub(r'[^a-zA-Z0-9_-]', '_', case_id), now_local.strftime('%Y%m%d_%H%M%S'))
    content = report('05. Abuse Evidence Collector', '%s | %s | %s UTC' %
                     (case_id, abuse_type, utc_now()), findings, evidence)
    emit(content, target)
    emit(content)


if __name__ == '__main__':
    main()
