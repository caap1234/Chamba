#!/bin/sh
# -*- coding: utf-8 -*-
''''exec "$(command -v python3 || { test -x /usr/local/cpanel/3rdparty/bin/python3 && echo /usr/local/cpanel/3rdparty/bin/python3; } || command -v python || echo python)" "$0" "$@" # '''
from __future__ import print_function, absolute_import, division, unicode_literals
"""
01. Abuse Mail Investigator
Plataformas: cPanel & DirectAdmin
Uso:
  python 01_abuse_mail_investigator.py
  python 01_abuse_mail_investigator.py --server cpanel --email usuario@dominio.com --days 3
  python 01_abuse_mail_investigator.py --server directadmin --domain dominio.com --days 7
  python 01_abuse_mail_investigator.py --days 1 --top 25

Investigación de spam, autenticaciones SMTP/Dovecot, remitentes, destinatarios,
volumen de envíos, scripts PHP (cwd) y correlación de envíos Webmail (127.0.0.1)
con X-Forwarded-For en logs de cPanel/DirectAdmin.
Incluye sección de evidencia con líneas completas listas para Iris.
"""

import argparse
import collections
import datetime as dt
import glob
import gzip
import io
import os
import re
import sys
from email.header import decode_header, make_header

import bz2
import socket
import subprocess
import time
import zlib

# Estas utilidades se mantienen en cada script para permitir su ejecución independiente.
try:
    input = raw_input
    text_type = unicode
except NameError:
    text_type = str

try:
    import lzma
    if not hasattr(lzma, 'open'):
        lzma = None
except ImportError:
    lzma = None

LOG_READ_ERRORS = (IOError, OSError, EOFError, ValueError, zlib.error)
ROTATION = re.compile(r'(?:\.\d+|[-.]\d{8}|-\d{4}-\d\d-\d\d|-[A-Za-z]{3}-\d{4}|-\d{1,2}-\d{4}|\.old|\.bak)?(?:\.gz|\.bz2|\.xz)?\Z')
XFF = re.compile(r'(?i)(?:^|\s)"?X-Forwarded-For\s*[:=]\s*"?([^"]*)')


def as_text(value):
    return value.decode('utf-8', 'replace') if isinstance(value, bytes) else value


SENSITIVE_FILENAME = re.compile(
    r'(?i)(?:^\.env(?:\.|$)|secret|credential|password|(?:^|[._-])(?:api[-_]?key|private[-_]?key)'
    r'(?:[._-]|$)|\.(?:pem|key|p12|pfx)$|^wp-config\.php$|^id_(?:rsa|dsa|ecdsa|ed25519)$)'
)


def sensitive_file(path, real):
    return any(SENSITIVE_FILENAME.search(os.path.basename(name)) for name in (path, real))


def unique_files(paths):
    seen = set()
    for path in sorted(paths):
        real = os.path.realpath(path)
        if real not in seen and os.path.isfile(path) and not sensitive_file(path, real):
            seen.add(real)
            yield path


def rotated_files(stems, since=None):
    paths = []
    for stem in stems:
        paths.extend(path for path in glob.glob(glob_escape(stem) + '*')
                     if ROTATION.match(path[len(stem):]))
        parent = os.path.dirname(stem)
        base = os.path.basename(stem)
        archive_dir = os.path.join(parent, 'archive')
        if parent and os.path.isdir(archive_dir):
            arch_stem = os.path.join(archive_dir, base)
            paths.extend(path for path in glob.glob(glob_escape(arch_stem) + '*')
                         if ROTATION.match(path[len(arch_stem):]))
    found = list(unique_files(paths))
    if since is not None:
        cutoff = time.mktime(since.timetuple()) - 86400
        stem_set = set(os.path.realpath(s) for s in stems if os.path.isfile(s))
        filtered = []
        for p in found:
            try:
                if os.path.realpath(p) in stem_set or os.path.getmtime(p) >= cutoff:
                    filtered.append(p)
            except OSError:
                filtered.append(p)
        return filtered
    return found


def glob_escape(path):
    return re.sub(r'([*?\[])', r'[\1]', path)


def log_lines(path):
    # Python 2.7 no incluye lzma. El descompresor del sistema se invoca sin shell.
    suffix = os.path.splitext(path)[1]
    if suffix not in ('.gz', '.bz2', '.xz'):
        suffix = os.path.splitext(os.path.realpath(path))[1]
    if suffix not in ('.gz', '.bz2', '.xz'):
        with io.open(path, 'r', encoding='utf-8', errors='replace') as stream:
            for line in stream:
                yield line.rstrip('\r\n')
        return
    process = None
    if suffix == '.xz' and lzma is None:
        process = subprocess.Popen(['xz', '-dc', '--', path], stdout=subprocess.PIPE)
        stream = process.stdout
    else:
        opener = {'.gz': gzip.open, '.bz2': bz2.BZ2File,
                  '.xz': lzma.open if lzma else None}[suffix]
        stream = opener(path, 'rb')
    try:
        for raw in stream:
            line = as_text(raw)
            if line.endswith('\n'):
                line = line[:-1]
                if line.endswith('\r'):
                    line = line[:-1]
            yield line
    finally:
        stream.close()
        if process is not None:
            if process.wait():
                raise IOError('xz no pudo descomprimir el archivo')


def normalize_ip(value):
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            address = value.encode('ascii') if sys.version_info[0] == 2 else value
            packed = socket.inet_pton(family, address)
            if family == socket.AF_INET6 and packed.startswith(b'\x00' * 10 + b'\xff\xff'):
                return socket.inet_ntop(socket.AF_INET, packed[12:])
            return socket.inet_ntop(family, packed)
        except (ValueError, TypeError, OSError, socket.error):
            pass
    return None


def trusted_peer(ip, trusted_proxies):
    if ip in trusted_proxies or ip == '::1':
        return True
    if ':' in ip:
        return ip.startswith(('fc', 'fd'))
    first, second = [int(part) for part in ip.split('.')[:2]]
    return first in (10, 127) or (first == 172 and 16 <= second <= 31) or (first == 192 and second == 168)


def add_trusted_proxy_option(parser):
    parser.add_argument('--trusted-proxy', action='append', default=[], metavar='IP',
                        help='IP de proxy confiable. Opción repetible.')


def get_trusted_proxies(parser, args):
    proxies = set(normalize_ip(ip) for ip in args.trusted_proxy)
    if None in proxies:
        parser.error('--trusted-proxy requiere una dirección IPv4 o IPv6 válida')
    return proxies


def connection_info(peer, forwarded, trusted_proxies):
    connection_ip = normalize_ip(peer)
    match = XFF.search(forwarded)
    if match:
        values = match.group(1).strip().split(',')
    else:
        # Algunos formatos Combined añaden el valor de XFF directamente.
        tail = forwarded.strip('"').strip()
        first = tail.split(',', 1)[0].strip()
        values = tail.split(',') if normalize_ip(first) else []
    chain = [normalize_ip(value.strip()) for value in values]
    if not connection_ip:
        return None, (), None
    if not chain or not all(chain):
        return connection_ip, (), connection_ip if not values else None
    if not trusted_peer(connection_ip, trusted_proxies):
        return connection_ip, (), None
    # Recorre desde la conexión; los valores a la izquierda del primer salto
    # no confiable pudieron haber sido suministrados por ese mismo salto.
    index = len(chain) - 1
    while index > 0 and trusted_peer(chain[index], trusted_proxies):
        index -= 1
    return connection_ip, tuple(chain[index + 1:] + [connection_ip]), chain[index]


SECRET_ASSIGNMENT = re.compile(
    r"""(?ix)(?P<key>(?<![\w-])["']?(?:[\w-]*(?:password|passwd|secret|token|api[-_]?key)|pass|pwd|"""
    r"""session[-_]?id|session|cpsess|authorization|cookie|set-cookie)["']?\s*(?:=|:)\s*)"""
    r"""(?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|<[^>]*>|(?:Bearer|Basic)\s+[^\s,;"']+|[^\s&,;"'<>]+)"""
)


def redact(value):
    value = re.sub(r'(?i)\bcpsess[0-9]+\b', 'cpsess[REDACTADO]', as_text(value))
    value = re.sub(r'(?i)(\b(?:set-cookie|cookie)\s*:\s*)[^"\r\n]+', r'\1[REDACTADO]', value)
    value = re.sub(r'(?i)(://[^\s/@:]+:)[^\s/@]+(@)', r'\1[REDACTADO]\2', value)

    def mask(match):
        secret = match.group('value')
        delimiters = secret[0] + secret[-1] if secret[0] in ('"', "'", '<') else ''
        return (match.group('key') + delimiters[:1] + '[REDACTADO]' + delimiters[1:])
    value = SECRET_ASSIGNMENT.sub(mask, value)
    return re.sub(r"""(?i)(--(?:password|passwd|token|secret|api-key)\s+)(?:"[^"]*"|'[^']*'|[^\s;]+)""",
                  r'\1[REDACTADO]', value)


def write_report(lines, output):
    report = u'\n'.join(redact(line) for line in lines) + u'\n'
    if output:
        try:
            with io.open(output, 'w', encoding='utf-8', newline='') as stream:
                stream.write(report)
            return
        except (IOError, OSError) as exc:
            read_warning(output, exc)
    if hasattr(sys.stdout, 'buffer'):
        sys.stdout.flush()
        sys.stdout.buffer.write(report.encode('utf-8'))
    elif sys.version_info[0] == 2:
        sys.stdout.write(report.encode('utf-8'))
    else:
        sys.stdout.write(report)


def read_warning(path, exc):
    message = redact(u'No se pudo leer %s: %s\n' % (as_text(path), as_text(str(exc))))
    sys.stderr.write(message.encode('utf-8') if sys.version_info[0] == 2 else message)


CLF_QUOTED = r'"((?:\\.|[^"\\])*)"'
LOG_PATTERN = re.compile(
    r'^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+' + CLF_QUOTED
    + r'\s+(\d{3})\s+(?:\d+|-)(?:\s+' + CLF_QUOTED + r'\s+' + CLF_QUOTED + r')?(.*)$'
)
CLF_DATE = re.compile(r'^(\d{1,2})/([A-Za-z]{3}|\d{2})/(\d{4}):(\d\d:\d\d:\d\d) ([+-])(\d\d):?(\d\d)$')
MONTHS = dict((month, index) for index, month in enumerate(
    'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(), 1))


def parse_clf_date(value):
    match = CLF_DATE.match(value)
    if not match:
        return None
    p1, p2, year, clock, sign, hours, minutes = match.groups()
    if p2.isdigit():
        v1, v2 = int(p1), int(p2)
        day_num, month_number = (v1, v2) if v1 > 12 else (v2, v1)
    else:
        day_num = int(p1)
        month_number = MONTHS.get(p2.title())
    if not month_number or int(hours) > 23 or int(minutes) > 59:
        return None
    try:
        wall_time = dt.datetime(int(year), month_number, day_num,
                                int(clock[0:2]), int(clock[3:5]), int(clock[6:8]))
        offset = dt.timedelta(hours=int(hours), minutes=int(minutes))
        return wall_time - offset if sign == '+' else wall_time + offset
    except (ValueError, OverflowError):
        return None


def parse_access(line, proxies):
    match = LOG_PATTERN.match(line)
    if not match:
        return None
    peer, user, date, request, status, referer, agent, suffix = match.groups()
    timestamp = parse_clf_date(date)
    if timestamp is None:
        return None
    parts = request.split()
    if len(parts) not in (2, 3) or (len(parts) == 3 and not re.match(r'^HTTP/\d+(?:\.\d+)?$', parts[2])):
        return None
    method, uri = parts[:2]
    connection = connection_info(peer, suffix.strip(), proxies)
    if not connection[0]:
        return None
    return timestamp, user, method, uri, status, agent, connection


def request_path(uri):
    if uri.startswith(('http://', 'https://')):
        # Evita que una autoridad malformada aborte el análisis del archivo.
        uri = re.sub(r'^https?://[^/?#]*', '', uri)
    return uri.split('?', 1)[0].split('#', 1)[0]


def local_to_utc(value):
    ts = time.mktime(value.timetuple())
    if hasattr(dt, 'timezone'):
        return dt.datetime.fromtimestamp(ts, dt.timezone.utc).replace(tzinfo=None)
    return dt.datetime.utcfromtimestamp(ts)


def connection_label(connection):
    peer, proxies, origin = connection
    return 'connection_ip=%s proxy_ips=%s origin_ip=%s' % (
        peer, ','.join(proxies) or '-', origin or 'no verificable')


# Expresiones regulares de Exim y logs del sistema
EXIM_LINE = re.compile(
    r'^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\s+(?:\[(\d+)\]\s+)?'
    r'(\S+)\s+(<=|=>|->|\*\*|==|Completed)\s*(.*)$'
)
EXIM_CWD = re.compile(
    r'^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\s+(?:\[(\d+)\]\s+)?'
    r'(?:(\S+)\s+)?cwd=(\S+)\s+\d+\s+args:\s*(.*)$'
)
SYSLOG_LINE = re.compile(r'^(\w{3})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)\s+')
ISOLOG_LINE = re.compile(r'^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)(?:[.,]\d+)?(Z|[+-]\d\d:?\d\d)?\s+')
IP_BRACKETS = re.compile(r'\[([0-9a-fA-F:.]+)\]')

AUTH_PROTOCOLS = set(['esmtpa', 'esmtpsa', 'smtpa', 'smtpsa', 'utf8esmtpa', 'utf8esmtpsa'])
LOCAL_PROTOCOLS = set(['local', 'local-bsmtp', 'local-esmtp'])
FILTER_USERS = set(['mail', 'exim', 'mailnull', 'debian-exim', 'dovecot'])
IGNORE_CWD = set(['/var/spool/exim', '/etc/csf', '/var/spool/cron', '/usr/local/cpanel/whostmgr/docroot'])
def detect_server_type():
    """Detecta automáticamente si el servidor es cPanel o DirectAdmin."""
    if os.path.isdir('/usr/local/cpanel'):
        return 'cpanel'
    if os.path.isdir('/usr/local/directadmin') or os.path.isfile('/usr/local/directadmin/directadmin'):
        return 'directadmin'
    return 'unknown'


def prompt_server_type():
    """Pregunta de forma interactiva el tipo de servidor si no se detectó o se requiere confirmación."""
    detected = detect_server_type()
    print("=" * 70)
    print("  01. Abuse Mail Investigator — Selección de Servidor")
    print("=" * 70)
    if detected != 'unknown':
        print("[*] Servidor detectado automáticamente: %s" % detected.upper())
        choice = input("¿Deseas continuar con '%s'? [S/n]: " % detected).strip().lower()
        if choice in ('', 's', 'si', 'y', 'yes'):
            return detected

    while True:
        print("\nSelecciona el entorno de trabajo:")
        print("  1) cPanel / WHM (/var/log/exim_mainlog)")
        print("  2) DirectAdmin (/var/log/exim/mainlog)")
        sel = input("Opción [1-2]: ").strip()
        if sel == '1':
            return 'cpanel'
        elif sel == '2':
            return 'directadmin'
        print("[!] Opción inválida. Intenta nuevamente.")


def field(key, line):
    """Extrae el valor de un campo clave (T=, P=, A=, U=) en la línea de Exim."""
    tokens = re.finditer(r'([^\s=]+)=(?:"((?:\\.|[^"\\])*)"|(<[^>]*>|\S+))|\S+', line)
    for token in tokens:
        if token.group(1) == key:
            quoted, plain = token.group(2, 3)
            return plain if quoted is None else quoted.replace(r'\"', '"').replace(r'\\', '\\')
    return ''


def clean_address(addr):
    """Limpia una dirección de correo quitando signos de menor/mayor y comillas."""
    if not addr:
        return ''
    m = re.search(r'<([^>\s]+)>', addr)
    if m:
        return m.group(1).lower().strip()
    return addr.strip().strip('<>"\'').lower()


def extract_addr(rest):
    """Extrae la dirección destinataria de las líneas => o **."""
    prefix = rest.split(' R=', 1)[0].split(' T=', 1)[0]
    m = re.search(r'<([^>\s]+)>', prefix)
    if m:
        return m.group(1)
    return rest.split(' ', 1)[0] or '(desconocido)'


def clean_subject(value):
    """Decodifica encabezados MIME encoded-word en asuntos."""
    if not value:
        return '(asunto no registrado)'
    try:
        encoded = value.encode('utf-8') if sys.version_info[0] == 2 else value
        decoded = text_type(make_header(decode_header(encoded)))
    except (ValueError, UnicodeError, LookupError):
        decoded = value
    return re.sub(r'\s+', ' ', decoded).strip()[:160]


def is_outbound_arrival(sender, protocol, auth, user_field, ip):
    """Determina si un correo recibido por Exim corresponde a un envío local/saliente."""
    if not clean_address(sender):
        return False
    if protocol in ('spam-scanned', 'scanned-ok'):
        return False
    if auth or protocol in AUTH_PROTOCOLS:
        return True
    if protocol in LOCAL_PROTOCOLS:
        return True
    if not ip and user_field and user_field.lower() not in FILTER_USERS:
        return True
    return False


def read_lines(paths, counter_dict):
    for path in paths:
        try:
            counter_dict['files_read'] += 1
            for line in log_lines(path):
                yield line
        except LOG_READ_ERRORS as exc:
            counter_dict['read_errors'] += 1
            read_warning(path, exc)


def parse_syslog_time(line, now):
    """Convierte timestamp clásico de syslog o ISO8601 a datetime."""
    m = ISOLOG_LINE.match(line)
    if m:
        try:
            ds = m.group(1)
            value = dt.datetime(int(ds[0:4]), int(ds[5:7]), int(ds[8:10]),
                                int(ds[11:13]), int(ds[14:16]), int(ds[17:19]))
            offset = m.group(2)
            if not offset:
                return local_to_utc(value)
            if offset == 'Z':
                return value
            offset = offset.replace(':', '')
            hours, minutes = int(offset[1:3]), int(offset[3:])
            if hours > 23 or minutes > 59:
                return None
            delta = dt.timedelta(hours=hours, minutes=minutes)
            return value - delta if offset[0] == '+' else value + delta
        except ValueError:
            return None
    m = SYSLOG_LINE.match(line)
    if not m or m.group(1) not in MONTHS:
        return None
    month, day, clock = MONTHS[m.group(1)], int(m.group(2)), m.group(3)
    try:
        candidate = dt.datetime(now.year, month, day,
                                int(clock[0:2]), int(clock[3:5]), int(clock[6:8]))
    except ValueError:
        return None
    if candidate > now + dt.timedelta(days=1):
        try:
            candidate = candidate.replace(year=candidate.year - 1)
        except ValueError:
            return None
    return local_to_utc(candidate)


def matches_account(value, email, domain):
    if email and value != email:
        return False
    if domain and value.rpartition('@')[2] != domain:
        return False
    return True


def search_webmail_forwarder(access_logs, local_sends, proxies, stats):
    matched = collections.Counter()
    evidence = []
    for line in read_lines(access_logs, stats):
        low = line.lower()
        if 'post ' not in low or ('webmail' not in low and 'roundcube' not in low and '3rdparty' not in low):
            continue
        event = parse_access(line, proxies)
        if event is None:
            continue
        stamp, user, method, uri, status, _, connection = event
        identity = clean_address(user)
        if method != 'POST' or not status.startswith(('2', '3')):
            continue
        endpoint = request_path(uri).lower()
        if not re.search(r'/(?:webmail|roundcube|3rdparty)(?:/|$)|/webmail[^/]*\.php$', endpoint):
            continue
        if any(abs((stamp - sent).total_seconds()) <= 180 for sent in local_sends.get(identity, ())):
            matched[connection_label(connection)] += 1
            if len(evidence) < 15:
                evidence.append(line)
    return matched, evidence


def build_report_section(out, title, counter, top=20, unit=''):
    out.extend(['', title])
    out.extend(u'{0:>8} {1} {2}'.format(count, unit, item)
               for item, count in counter.most_common(top))
    if not counter:
        out.append('Sin registros.')


def main():
    epilog = (
        "Ejemplos de ejecución directa en terminal (One-liner):\n"
        "  python <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/01_abuse_mail_investigator.py)\n"
        "  python <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/01_abuse_mail_investigator.py) --email cuenta@dominio.com --days 5\n"
        "  python <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/01_abuse_mail_investigator.py) --domain dominio.com --top 30\n"
        "  python <(curl -sL https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/01_abuse_mail_investigator.py) --server directadmin\n"
    )
    desc = '01. Abuse Mail Investigator — Auditoría Forense de Exim, Dovecot y Webmail (cPanel & DirectAdmin)'
    parser = argparse.ArgumentParser(
        description=desc,
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--server', choices=['cpanel', 'directadmin', 'auto'], default='auto',
                        help='Tipo de servidor (cpanel o directadmin). Auto por defecto.')
    parser.add_argument('--email', help='Filtrar específicamente por cuenta de correo (ej. info@empresa.com)')
    parser.add_argument('--domain', help='Filtrar por dominio completo (ej. empresa.com)')
    parser.add_argument('--days', type=int, default=3, help='Días hacia atrás a investigar (por defecto 3)')
    parser.add_argument('--top', type=int, default=20, help='Límite de elementos por sección (por defecto 20)')
    parser.add_argument('--output', help='Ruta para guardar el reporte en un archivo')
    parser.add_argument('--exim-log', help='Ruta personalizada de log de Exim')
    parser.add_argument('--mail-log', help='Ruta personalizada de log de Dovecot/Mail')
    parser.add_argument('--cpanel-access-log', help='Ruta personalizada de access_log de cPanel')
    parser.add_argument('--interactive', action='store_true', help='Iniciar en modo interactivo')
    add_trusted_proxy_option(parser)

    # Si se ejecuta sin parámetros en una terminal interactiva, guiar al analista
    if len(sys.argv) == 1 and sys.stdin.isatty():
        print("=" * 70)
        print("  01. Abuse Mail Investigator — Asistente de Inicio")
        print("=" * 70)
        print("Selecciona cómo deseas ejecutar:")
        print("  1) Asistente interactivo guiado (Paso a paso) [Recomendado]")
        print("  2) Auditoría general del servidor (últimos 3 días)")
        print("  3) Ver opciones y ejemplos de comando (--help)")
        opt = input("Opción [1-3, def: 1]: ").strip()
        if opt == '3':
            parser.print_help()
            sys.exit(0)
        elif opt == '1' or opt == '':
            sys.argv.append('--interactive')

    args = parser.parse_args()
    proxies = get_trusted_proxies(parser, args)

    # Selección de servidor
    server = args.server
    if args.interactive or server == 'auto':
        detected = detect_server_type()
        if args.interactive:
            server = prompt_server_type()
            # Preguntar por objetivo
            print("\n¿Qué objetivo deseas auditar?")
            print("  1) Auditoría general del servidor")
            print("  2) Una cuenta de correo específica")
            print("  3) Todo un dominio")
            obj_sel = input("Opción [1-3, def: 1]: ").strip()
            if obj_sel == '2':
                args.email = input("Ingresa la cuenta de correo (ej. info@empresa.com): ").strip()
            elif obj_sel == '3':
                args.domain = input("Ingresa el dominio (ej. empresa.com): ").strip()

            days_in = input("Días hacia atrás a analizar [por defecto 3]: ").strip()
            if days_in.isdigit():
                args.days = int(days_in)
        else:
            if detected != 'unknown':
                server = detected
            else:
                if sys.stdin.isatty():
                    server = prompt_server_type()
                else:
                    server = 'cpanel'  # Fallback si no es tty

    # Configuración de rutas según servidor
    if server == 'cpanel':
        exim_stem = args.exim_log or '/var/log/exim_mainlog'
        mail_stems = ['/var/log/maillog', '/var/log/secure']
        cpanel_access_stems = [
            '/usr/local/cpanel/logs/access_log'
        ]
    else:  # directadmin
        exim_stem = args.exim_log or '/var/log/exim/mainlog'
        mail_stems = ['/var/log/maillog', '/var/log/dovecot.log', '/var/log/messages']
        cpanel_access_stems = [
            '/var/log/directadmin/access.log', '/var/log/directadmin/access_log'
        ]

    target_email = clean_address(as_text(args.email)) if args.email else None
    target_domain = as_text(args.domain).lower().strip() if args.domain else None

    # Si se especificó email pero no domain, deducir domain
    if target_email and '@' in target_email and not target_domain:
        target_domain = target_email.split('@', 1)[-1]

    now = dt.datetime.now()
    since = now - dt.timedelta(days=args.days)
    since_str = since.strftime('%Y-%m-%d %H:%M:%S')
    now_str = now.strftime('%Y-%m-%d %H:%M:%S')

    exim_files = rotated_files([exim_stem], since=since if args.days > 0 else None)
    mail_files = rotated_files([args.mail_log] if args.mail_log else mail_stems, since=since if args.days > 0 else None)
    access_files = rotated_files([args.cpanel_access_log] if args.cpanel_access_log else cpanel_access_stems, since=since if args.days > 0 else None)

    if not exim_files:
        print("[!] ERROR: No se encontraron archivos de log de Exim en la ruta '%s'." % exim_stem, file=sys.stderr)
        print("    Verifica la ruta o utiliza --exim-log /ruta/al/log", file=sys.stderr)
        sys.exit(1)

    counters = collections.Counter()
    source_stats = collections.defaultdict(collections.Counter)
    arrivals = {}
    deliveries = []
    cwd_events = []
    arrivals_by_pid = collections.defaultdict(list)
    local_sends = collections.defaultdict(list)
    smtp_sessions = collections.defaultdict(list)
    senders, auth_users, ips, subjects, recipients, cwd_dirs = [collections.Counter() for _ in range(6)]
    evidence = collections.defaultdict(list)
    failure_reasons = collections.Counter()
    defer_reasons = collections.Counter()

    def record(source, line):
        source = as_text(source)
        if len(evidence[source]) < 10:
            evidence[source].append(line)

    for line in read_lines(exim_files, source_stats['Exim']):
        ts_prefix = line[:19]
        if len(ts_prefix) == 19 and ts_prefix[4] == '-' and ts_prefix[10] == ' ':
            if ts_prefix < since_str or ts_prefix > now_str:
                continue
        cwd_match = EXIM_CWD.match(line)
        event = cwd_match or EXIM_LINE.match(line)
        if not event:
            continue
        try:
            ds = event.group(1)
            timestamp = dt.datetime(int(ds[0:4]), int(ds[5:7]), int(ds[8:10]),
                                    int(ds[11:13]), int(ds[14:16]), int(ds[17:19]))
        except ValueError:
            continue
        if not since <= timestamp <= now:
            continue
        if cwd_match:
            _, pid, msgid, cwd, command = event.groups()
            if cwd not in IGNORE_CWD and not re.search(r'(?<!\S)-(?:Mc|q\S*)\b', command):
                cwd_events.append((timestamp, pid, msgid, cwd, line))
            continue
        _, pid, msgid, flag, rest = event.groups()
        if flag in ('=>', '->', '**', '=='):
            deliveries.append((timestamp, msgid, flag, rest, line))
            continue
        if flag != '<=' or msgid in arrivals:
            continue
        sender = clean_address(rest.split(None, 1)[0]) if rest else ''
        protocol = field('P', rest).lower()
        auth_field = field('A', rest)
        # Exim registra A=autenticador:identidad[:identidad_autorizada].
        identity = clean_address(auth_field.split(':')[1]) if ':' in auth_field else ''
        local_user = clean_address(field('U', rest))
        host = re.search(r'(?<!\S)H=(.*?)(?=\s(?:[A-Z]|id)=|$)', rest)
        peer_match = IP_BRACKETS.findall(host.group(1)) if host else []
        peer = normalize_ip(peer_match[-1]) if peer_match else None
        if not is_outbound_arrival(sender, protocol, auth_field, local_user, peer):
            continue
        if not any(matches_account(value, target_email, target_domain)
                   for value in (sender, identity)):
            continue
        subject = clean_subject(field('T', rest))
        arrivals[msgid] = timestamp
        if pid:
            arrivals_by_pid[pid].append((timestamp, msgid))
        senders[sender] += 1
        if subject != '(asunto no registrado)':
            subjects[subject] += 1
        if peer:
            ips[peer] += 1
        if identity:
            auth_users[identity] += 1
        if peer and identity:
            sent = local_to_utc(timestamp)
            if peer == '::1' or peer.startswith('127.'):
                local_sends[identity].append(sent)
            else:
                smtp_sessions[(identity, peer)].append(sent)
        record('Exim — envíos salientes', line)

    delivery_labels = {'=>': 'Entregas', '->': 'Entregas', '**': 'Fallos permanentes', '==': 'Diferimientos'}
    seen_deliveries = set()
    for timestamp, msgid, flag, rest, line in deliveries:
        if msgid not in arrivals or timestamp < arrivals[msgid] or line in seen_deliveries:
            continue
        seen_deliveries.add(line)
        label = delivery_labels[flag]
        counters[label] += 1
        if flag in ('=>', '->'):
            recipients[clean_address(extract_addr(rest))] += 1
        else:
            detail = redact(rest).partition(' SMTP error from remote mail server')
            reason = 'SMTP error from remote mail server' if detail[1] else detail[0][-120:]
            reasons = failure_reasons if flag == '**' else defer_reasons
            reasons[reason or '(sin detalle)'] += 1
        record(u'Exim — ' + label, line)

    seen_cwd = set()
    for timestamp, pid, msgid, cwd, line in cwd_events:
        if line in seen_cwd:
            continue
        seen_cwd.add(line)
        if msgid:
            related = msgid in arrivals and abs((arrivals[msgid] - timestamp).total_seconds()) <= 10
        else:
            candidates = [message for sent, message in arrivals_by_pid.get(pid, ())
                          if 0 <= (sent - timestamp).total_seconds() <= 10]
            related = len(candidates) == 1
        if related:
            cwd_dirs[cwd] += 1
            record('Exim — cwd correlacionado por ID o PID', line)
        elif not (target_email or target_domain) and not msgid:
            counters['cwd_sin_vinculo'] += 1
            record('Exim — cwd sin vínculo verificable', line)

    dovecot_ok, dovecot_fail, dovecot_links = [collections.Counter() for _ in range(3)]
    utc_since, utc_now = local_to_utc(since), local_to_utc(now)
    for line in read_lines(mail_files, source_stats['Dovecot']):
        if 'dovecot' not in line.lower():
            continue
        if not re.search(r'\bdovecot(?:\[\d+\])?:', line, re.I):
            continue
        stamp = parse_syslog_time(line, now)
        if stamp is None or not utc_since <= stamp <= utc_now:
            continue
        failed = bool(re.search(
            r'auth(?:entication)? failed|authentication failure|password mismatch|unknown user|user not found|auth_failed',
            line, re.I))
        success = bool(re.search(r'\b(?:imap|pop3|submission)-login:\s*(?:Info:\s*)?(?:Login|Logged in):\s*user=', line, re.I))
        if not (failed or success):
            continue
        user = re.search(r'\buser=(?:<([^>]*)>|([^\s,;]+))', line)
        identity = clean_address(user.group(1) or user.group(2)) if user else ''
        if not matches_account(identity, target_email, target_domain):
            continue
        remote = re.search(r'\brip=([^,\s]+)', line)
        peer = normalize_ip(remote.group(1)) if remote else None
        if failed:
            dovecot_fail[identity or '(desconocido)'] += 1
            record('Dovecot — autenticaciones fallidas', line)
        else:
            dovecot_ok[identity or '(desconocido)'] += 1
            record('Dovecot — autenticaciones exitosas', line)
            if any(0 <= (sent - stamp).total_seconds() <= 300
                   for sent in smtp_sessions.get((identity, peer), ())):
                dovecot_links[u'%s %s' % (identity, peer)] += 1
                record('Dovecot — acceso correlacionado', line)

    xff, web_lines = search_webmail_forwarder(access_files if local_sends else [],
                                              local_sends, proxies, source_stats['Webmail/XFF'])
    if web_lines:
        evidence[u'Webmail/XFF — accesos correlacionados'] = web_lines
    exim_finding = u'Exim: %d envíos salientes, %d entregas, %d fallos, %d diferimientos.' % (
        len(arrivals), counters['Entregas'], counters['Fallos permanentes'], counters['Diferimientos'])
    cwd_finding = u'Exim cwd: %d vinculados, %d sin vínculo en auditoría general.' % (
        sum(cwd_dirs.values()), counters['cwd_sin_vinculo'])
    dovecot_finding = u'Dovecot: %d éxitos, %d fallos, %d accesos previos por cuenta e IP (hasta 5 min).' % (
        sum(dovecot_ok.values()), sum(dovecot_fail.values()), sum(dovecot_links.values()))
    webmail_finding = u'Webmail/XFF: %d accesos POST próximos a un envío local de la misma cuenta (±180 s).' % (
        sum(xff.values()))
    out = [
        'Fuente o herramienta de investigación',
        '01. Abuse Mail Investigator (%s)' % server,
        'Título/resumen de consulta',
        u'Correo saliente para %s de %s a %s (hora local)' % (target_email or target_domain or server, since, now),
        'Hallazgos principales',
        exim_finding, cwd_finding, dovecot_finding, webmail_finding,
    ]
    for source, paths in [('Exim', exim_files), ('Dovecot', mail_files), ('Webmail/XFF', access_files)]:
        stats = source_stats[source]
        out.append(u'%s: %d archivos localizados, %d aperturas intentadas, %d errores de lectura.' % (
            source, len(paths), stats['files_read'], stats['read_errors']))
    for title, counts in [
        ('Exim — remitentes', senders), ('Exim — identidades autenticadas', auth_users),
        ('Exim — connection_ip', ips), ('Exim — asuntos', subjects), ('Exim — destinatarios', recipients),
        ('Exim — directorios cwd vinculados', cwd_dirs),
        ('Exim — motivos de fallo', failure_reasons), ('Exim — motivos de diferimiento', defer_reasons),
        ('Dovecot — éxitos por cuenta', dovecot_ok),
        ('Dovecot — fallos por cuenta', dovecot_fail), ('Dovecot — accesos correlacionados', dovecot_links),
        ('Webmail/XFF — IP de conexión, proxies y origen', xff),
    ]:
        build_report_section(out, title, counts, args.top)
    out.extend(['', 'Detalles forenses y evidencia'])
    for source, title, finding in [
        ('Exim', 'Correo saliente y entregas', u'%s %s' % (exim_finding, cwd_finding)),
        ('Dovecot', 'Autenticaciones de correo', dovecot_finding),
        ('Webmail/XFF', 'Accesos próximos a envíos locales', webmail_finding),
    ]:
        out.extend(['', u'--- [NOTA IRIS] Fuente: %s ---' % source,
                    u'Título / Resumen: %s' % title, u'Hallazgos: %s' % finding,
                    'Evidencia cruda:'])
        sections = [key for key in sorted(evidence) if key.startswith(source)]
        for key in sections:
            out.append(key)
            out.extend(evidence[key])
        if not sections:
            out.append('Sin líneas coincidentes.')
    write_report(out, args.output)


if __name__ == '__main__':
    main()
