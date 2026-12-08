#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
02. Web Access Investigator
Plataformas: Apache / Nginx / LiteSpeed en cPanel, DirectAdmin o Linux Genérico
Uso:
  python3 02_web_access_investigator.py
  python3 02_web_access_investigator.py --server cpanel --domain midominio.com --file wso.php
  python3 02_web_access_investigator.py --server directadmin --domain midominio.com --post-only
  python3 02_web_access_investigator.py --domain midominio.com --time "2026-11-02 14:30:00" --window-minutes 60
  python3 02_web_access_investigator.py --ip 185.220.101.5

Investiga accesos web a archivos sospechosos (webshells, uploader, wp-login, xmlrpc),
analiza métodos POST, códigos HTTP, IPs atacantes, User-Agents y reconstruye la
actividad antes y después de una hora de modificación o compromiso.
Incluye sección de evidencia con líneas completas de logs listas para Iris.
"""

from __future__ import print_function, absolute_import, division

import argparse
import collections
import datetime as dt
import glob
import gzip
import io
import os
import re
import sys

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


def rotated_files(stems):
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
    return list(unique_files(paths))


def glob_escape(path):
    return re.sub(r'([*?\[])', r'[\1]', path)


def log_lines(path):
    # Python 2.7 no incluye lzma. El descompresor del sistema se invoca sin shell.
    suffix = os.path.splitext(path)[1]
    if suffix not in ('.gz', '.bz2', '.xz'):
        suffix = os.path.splitext(os.path.realpath(path))[1]
    process = None
    if suffix == '.xz' and lzma is None:
        process = subprocess.Popen(['xz', '-dc', '--', path], stdout=subprocess.PIPE)
        stream = process.stdout
    else:
        opener = {'.gz': gzip.open, '.bz2': bz2.BZ2File,
                  '.xz': lzma.open if lzma else None}.get(suffix, open)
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
    day, month, year, clock, sign, hours, minutes = match.groups()
    month_number = int(month) if month.isdigit() else MONTHS.get(month.title())
    if not month_number or int(hours) > 23 or int(minutes) > 59:
        return None
    try:
        wall_time = dt.datetime.strptime('%s-%02d-%s %s' % (year, month_number, day, clock),
                                        '%Y-%m-%d %H:%M:%S')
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


SUSPICIOUS_NAMES = [
    'wso', 'c99', 'r57', 'b374k', 'alfa', 'shell', 'uploader', 'up.php', 'mini.php',
    'wp-login.php', 'xmlrpc.php', 'admin-ajax.php', 'eval-stdin.php', 'alfashell',
    'marv', 'vuln', 'backdoor', 'cmd.php', 'sh.php', 'system.php', 'radio.php'
]


def detect_server_type():
    """Detecta si el servidor es cPanel, DirectAdmin o Genérico."""
    if os.path.isdir('/usr/local/cpanel'):
        return 'cpanel'
    if os.path.isdir('/usr/local/directadmin'):
        return 'directadmin'
    return 'generic'


def prompt_server_type():
    detected = detect_server_type()
    print("=" * 70)
    print("  02. Web Access Investigator — Selección de Servidor")
    print("=" * 70)
    if detected != 'generic':
        print("[*] Servidor detectado automáticamente: %s" % detected.upper())
        choice = input("¿Deseas continuar con '%s'? [S/n]: " % detected).strip().lower()
        if choice in ('', 's', 'si', 'y', 'yes'):
            return detected

    while True:
        print("\nSelecciona el entorno:")
        print("  1) cPanel / WHM (/etc/apache2/logs/domlogs/...)")
        print("  2) DirectAdmin (/var/log/httpd/domains/...)")
        print("  3) Linux Genérico (/var/log/apache2/ o /var/log/nginx/)")
        sel = input("Opción [1-3]: ").strip()
        if sel == '1':
            return 'cpanel'
        elif sel == '2':
            return 'directadmin'
        elif sel == '3':
            return 'generic'
        print("[!] Opción inválida. Intenta nuevamente.")


def get_domlog_files(server, domain=None, custom_path=None):
    """Obtiene la lista de archivos de log según el servidor y dominio."""
    if custom_path:
        if glob.has_magic(custom_path) and not os.path.isfile(custom_path):
            return list(unique_files(glob.glob(custom_path)))
        return rotated_files([custom_path])

    if server == 'generic':
        return rotated_files(['/var/log/apache2/access.log', '/var/log/httpd/access_log',
                              '/var/log/nginx/access.log'])
    if server == 'cpanel':
        bases = ['/etc/apache2/logs/domlogs', '/usr/local/apache/domlogs', '/var/log/nginx/domains']
        bases += [path for base in bases[:2] for path in glob.glob(os.path.join(base, '*'))
                  if os.path.isdir(path)]
    else:
        bases = ['/var/log/httpd/domains', '/var/log/nginx/domains']
    if domain:
        return rotated_files([os.path.join(base, domain + suffix) for base in bases
                              for suffix in ('', '-ssl_log', '.log', '.ssl.log')])
    return list(unique_files(
        path for base in bases for path in glob.glob(glob_escape(base) + '/*')
        if not re.search(r'\.(?:bytes|offset|error\.log)(?:[.-]|$)', os.path.basename(path))
    ))


def is_suspicious_uri(uri):
    """Determina si la URI solicitada contiene patrones sospechosos."""
    uri_lower = uri.lower()
    for s in SUSPICIOUS_NAMES:
        if s in uri_lower:
            return True
    if '/wp-content/uploads/' in uri_lower and uri_lower.endswith('.php'):
        return True
    if re.search(r'\.(?:ico|png|jpg|gif|css|txt)\.php\b', uri_lower):
        return True
    return False


def main():
    epilog = (
        "Ejemplos de ejecución directa en terminal (One-liner):\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/02_web_access_investigator.py) --domain cliente.com --file wso.php\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/02_web_access_investigator.py) --domain cliente.com --post-only\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/02_web_access_investigator.py) --ip 185.220.101.5\n"
    )
    parser = argparse.ArgumentParser(
        description='02. Web Access Investigator — Análisis Forense de Logs Apache, Nginx y LiteSpeed',
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--server', choices=['cpanel', 'directadmin', 'generic', 'auto'], default='auto')
    parser.add_argument('--domain', help='Dominio a investigar (ej. midominio.com)')
    parser.add_argument('--file', help='Nombre de archivo o endpoint sospechoso (ej. wso.php, wp-login.php, shell.php)')
    parser.add_argument('--ip', help='Filtrar peticiones originadas por una IP específica')
    parser.add_argument('--post-only', action='store_true', help='Filtrar exclusivamente peticiones con método POST')
    parser.add_argument('--status', help='Filtrar por código HTTP específico (ej. 200, 403, 500 o lista 200,403)')
    parser.add_argument('--time', help='Marca de tiempo central de referencia (formato: "YYYY-MM-DD HH:MM:SS")')
    parser.add_argument('--window-minutes', type=int, default=60, help='Ventana en minutos antes y después del tiempo de referencia (def: 60)')
    parser.add_argument('--days', type=int, default=3, help='Días hacia atrás a inspeccionar si no se especifica --time (def: 3)')
    parser.add_argument('--log-path', help='Ruta personalizada directa a un archivo o patrón de domlog')
    parser.add_argument('--top', type=int, default=20, help='Cantidad de resultados por sección (def: 20)')
    parser.add_argument('--output', help='Ruta para guardar el reporte en un archivo')
    parser.add_argument('--interactive', action='store_true', help='Ejecución en modo interactivo')

    if len(sys.argv) == 1 and sys.stdin.isatty():
        print("=" * 70)
        print("  02. Web Access Investigator — Asistente de Inicio")
        print("=" * 70)
        print("Selecciona cómo deseas ejecutar:")
        print("  1) Asistente interactivo guiado (Paso a paso) [Recomendado]")
        print("  2) Ver ayuda completa y opciones de comando (--help)")
        opt = input("Opción [1-2, def: 1]: ").strip()
        if opt == '2':
            parser.print_help()
            sys.exit(0)
        else:
            sys.argv.append('--interactive')

    add_trusted_proxy_option(parser)
    args = parser.parse_args()
    proxies = get_trusted_proxies(parser, args)

    # Selección de servidor
    server = args.server
    if args.interactive or server == 'auto':
        detected = detect_server_type()
        if args.interactive:
            server = prompt_server_type()
        else:
            server = detected if detected != 'unknown' else 'generic'

    domain = args.domain.strip().lower() if args.domain else None
    if not domain and not args.log_path and sys.stdin.isatty() and args.interactive:
        domain_input = input("Ingresa el dominio a investigar (o Enter para analizar todos los disponibles): ").strip().lower()
        if domain_input:
            domain = domain_input

    # Ventana temporal
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) if hasattr(dt, 'timezone') else dt.datetime.utcnow()
    ref_time = None
    window_delta = dt.timedelta(minutes=args.window_minutes)
    if args.time:
        try:
            ref_time = local_to_utc(dt.datetime.strptime(args.time, '%Y-%m-%d %H:%M:%S'))
            time_start = ref_time - window_delta
            time_end = ref_time + window_delta
        except ValueError:
            print("[!] Formato de fecha inválido para --time. Usa: 'YYYY-MM-DD HH:MM:SS'", file=sys.stderr)
            sys.exit(1)
    else:
        time_end = now
        time_start = now - dt.timedelta(days=args.days)

    target_file = request_path(as_text(args.file).strip()).lower() if args.file else None
    if args.file and not target_file:
        parser.error('--file requiere una ruta o nombre de archivo')
    target_ip = normalize_ip(args.ip.strip()) if args.ip else None
    if args.ip and not target_ip:
        parser.error('--ip requiere una dirección IPv4 o IPv6 válida')
    target_statuses = set(code.strip() for code in args.status.split(',')) if args.status else set()
    if any(not re.match(r'^[1-5][0-9]{2}$', code) for code in target_statuses):
        parser.error('--status requiere códigos HTTP separados por comas')

    log_files = get_domlog_files(server, domain=domain, custom_path=args.log_path)
    if not log_files:
        print("[!] No se encontraron archivos de log para el dominio o servidor indicado.", file=sys.stderr)
        print("    Verifica con --log-path /ruta/al/access_log", file=sys.stderr)
        sys.exit(1)

    # Contadores y colecciones
    ip_counter = collections.Counter()
    uri_counter = collections.Counter()
    post_uris = collections.Counter()
    status_counter = collections.Counter()
    user_agents = collections.Counter()
    before_activity = collections.Counter()
    after_activity = collections.Counter()
    hourly_activity = collections.Counter()

    suspicious_hits = 0
    total_parsed = 0
    matched = 0
    raw_evidence = []
    xff_counter = collections.Counter()
    read_errors = 0

    for path in log_files:
        try:
            for line in log_lines(path):
                event = parse_access(line, proxies)
                if event is None:
                    continue
                timestamp, _, method, uri, status, agent, connection = event
                if not time_start <= timestamp <= time_end:
                    continue
                total_parsed += 1
                peer, _, origin = connection
                resource = request_path(uri)
                if target_ip and target_ip != (origin or peer):
                    continue
                if args.post_only and method != 'POST':
                    continue
                if target_statuses and status not in target_statuses:
                    continue
                if target_file:
                    comparable = resource.lower()
                    if '/' not in target_file:
                        comparable = comparable.rsplit('/', 1)[-1]
                    if target_file != comparable:
                        continue

                matched += 1
                suspicious_hits += bool(is_suspicious_uri(resource) or target_file)
                ip_counter[origin or peer] += 1
                xff_counter[connection_label(connection)] += 1
                uri_counter[resource] += 1
                status_counter[status] += 1
                if method == 'POST':
                    post_uris[resource] += 1
                if agent:
                    user_agents[redact(agent)[:90]] += 1
                hourly_activity[timestamp.strftime('%Y-%m-%d %H:00')] += 1

                if ref_time:
                    bucket = before_activity if timestamp < ref_time else after_activity
                    bucket['%s %s %s (%s)' % (timestamp.strftime('%H:%M:%S'), method,
                                               resource, origin or peer)] += 1
                if len(raw_evidence) < 25:
                    raw_evidence.append(line)
        except LOG_READ_ERRORS as exc:
            read_errors += 1
            read_warning(path, exc)

    out = [
        'Fuente o herramienta de investigación',
        '02. Web Access Investigator (%s)' % server,
        'Título/resumen de consulta',
        'Accesos web de %s a %s UTC' % (time_start, time_end),
        u'Dominio=%s archivo=%s IP=%s POST=%s HTTP=%s' % (
            as_text(domain or '-'), target_file or '-', target_ip or '-', args.post_only,
            ','.join(sorted(target_statuses)) or '-'),
        'Hallazgos principales',
        'Access logs: %d archivos localizados, %d errores de lectura.' % (len(log_files), read_errors),
        'Peticiones en rango: %d; coincidencias: %d; sospechosas: %d' % (
            total_parsed, matched, suspicious_hits),
    ]

    if domain and (server == 'generic' or args.log_path):
        out.append('El dominio requiere un log propio; CLF no incluye el host virtual.')

    # Tablas de resumen
    def add_table(title, counter, top_n=args.top, unit='peticiones'):
        out.append("\n" + title)
        out.append("-" * len(title))
        if not counter:
            out.append("Sin registros.")
            return
        for k, v in counter.most_common(top_n):
            out.append(u"{0:>8} {1} {2}".format(v, unit, k))

    add_table("TOP IPs CON MÁS ACCESOS", ip_counter)
    add_table("TOP RECURSOS / ENDPOINTS SOLICITADOS", uri_counter)
    add_table("TOP PETICIONES CON MÉTODO POST (Potencial explotación/subida)", post_uris)
    add_table("CÓDIGOS DE RESPUESTA HTTP", status_counter)
    add_table("TOP USER-AGENTS", user_agents)
    add_table("DISTRIBUCIÓN HORARIA DE PETICIONES", hourly_activity)

    add_table("Access logs / XFF", xff_counter)

    if ref_time:
        out.append("\n" + "=" * 80)
        out.append("CRONOLOGÍA ALREDEDOR DEL EVENTO (%s):" % ref_time.strftime('%Y-%m-%d %H:%M:%S'))
        out.append("=" * 80)
        add_table("ACTIVIDAD PREVIA AL EVENTO (ANTES)", before_activity, top_n=10)
        add_table("ACTIVIDAD POSTERIOR AL EVENTO (DESPUÉS)", after_activity, top_n=10)

    out.extend(['', 'Detalles forenses y evidencia', 'Access logs — líneas coincidentes'])
    out.extend(raw_evidence or ['Sin líneas que coincidan con los filtros.'])
    write_report(out, args.output)


if __name__ == '__main__':
    main()

