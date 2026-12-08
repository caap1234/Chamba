#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
07. Suspicious Activity Correlator
Plataformas: cPanel, DirectAdmin y Linux Genérico
Uso:
  python3 07_suspicious_activity_correlator.py
  python3 07_suspicious_activity_correlator.py --server cpanel --ip 198.51.100.2 --hours 12
  python3 07_suspicious_activity_correlator.py --server directadmin --user cliente1 --domain cliente.com --hours 24
  python3 07_suspicious_activity_correlator.py --ip 198.51.100.2 --user cliente1 --time "2026-11-02 15:30:00"

Cruza y correlaciona en una misma línea de tiempo (timeline forense unificado):
1. Accesos Web (Apache/Nginx domlogs)
2. Envíos y scripts de Correo (Exim mainlog y cwd)
3. Autenticaciones Dovecot (IMAP/POP3)
4. Sesiones administrativas de Panel (cPanel/WHM/DirectAdmin login y access_log)
5. Intentos y accesos SSH (secure/auth.log)
6. Modificaciones de archivos en el sistema de archivos
Incluye sección de evidencia con líneas de log completas listas para Iris.
"""

from __future__ import print_function, absolute_import, division

import argparse
import collections
import contextlib
import bz2
import datetime as dt
import glob
import gzip
import zlib
import io
import tempfile
import time

try:
    import lzma
    if not hasattr(lzma, 'open'):
        lzma = None
except ImportError:
    lzma = None
import os
import re
import subprocess
import sys
import stat

MONTHS = {
    'Jan': 1, 'Feb': 2, 'Mar': 3, 'Apr': 4, 'May': 5, 'Jun': 6,
    'Jul': 7, 'Aug': 8, 'Sep': 9, 'Oct': 10, 'Nov': 11, 'Dec': 12
}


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


def detect_server_type():
    if os.path.isdir('/usr/local/cpanel'):
        return 'cpanel'
    if os.path.isdir('/usr/local/directadmin'):
        return 'directadmin'
    return 'generic'


def prompt_server_type():
    detected = detect_server_type()
    print("=" * 70)
    print("  07. Suspicious Activity Correlator — Selección de Servidor")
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
        sel = prompt("Opción [1-3]: ").strip()
        if sel == '1':
            return 'cpanel'
        elif sel == '2':
            return 'directadmin'
        elif sel == '3':
            return 'generic'
        print("[!] Opción inválida. Intenta nuevamente.")


def to_utc(value, zone=None):
    if zone:
        if zone == 'Z':
            return value
        digits = zone[1:].replace(':', '')
        hours, minutes = int(digits[:2]), int(digits[2:])
        if hours > 23 or minutes > 59:
            raise ValueError('Offset inválido')
        delta = dt.timedelta(hours=hours, minutes=minutes)
        return value - delta if zone[0] == '+' else value + delta
    return utc_from_timestamp(time.mktime(value.timetuple())).replace(
        microsecond=value.microsecond)


def parse_clf_date(value):
    match = re.match(r'^(\d{1,2})/([A-Za-z]{3}|\d{2})/(\d{4}):(\d\d:\d\d:\d\d)'
                     r'(?:\s+([+-]\d{2}:?\d{2}|Z))?$', value)
    if match:
        day, month, year, clock, zone = match.groups()
        month = int(month) if month.isdigit() else MONTHS.get(month.title(), 0)
        try:
            stamp = dt.datetime.strptime('%s-%02d-%s %s' % (year, month, day, clock),
                                         '%Y-%m-%d %H:%M:%S')
            return to_utc(stamp, zone)
        except (ValueError, OverflowError):
            pass
    return None


def parse_syslog_date(line, now):
    iso = re.match(r'^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)'
                   r'(?:\.(\d+))?(?:\s?(Z|[+-]\d\d:?\d\d))?', line)
    try:
        if iso:
            day, clock, fraction, zone = iso.groups()
            stamp = dt.datetime.strptime(day + ' ' + clock, '%Y-%m-%d %H:%M:%S')
            if fraction:
                stamp = stamp.replace(microsecond=int((fraction + '000000')[:6]))
            return to_utc(stamp, zone)
        legacy = re.match(r'^(\w{3})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)', line)
        if legacy and legacy.group(1) in MONTHS:
            month, day, clock = legacy.groups()
            year = now.year - int((MONTHS[month], int(day)) > (now.month, now.day))
            stamp = dt.datetime.strptime('%d-%02d-%s %s' % (year, MONTHS[month], day, clock),
                                         '%Y-%m-%d %H:%M:%S')
            return to_utc(stamp)
    except (ValueError, OverflowError):
        pass
    return None


def parse_cpanel_date(line, now):
    for stamp in re.findall(r'\[([^\]]+)\]', line):
        value = parse_clf_date(stamp) or parse_syslog_date(stamp, now)
        if value:
            return value
    return parse_syslog_date(line, now)


def term_matches(line, term, boundary):
    return bool(term and re.search(r'(?<!' + boundary + ')' + re.escape(term) +
                                   r'(?!' + boundary + ')', line, re.I))


def classify_event(source, path, line, now):
    if source == 'Exim':
        if 'authenticator failed' in line.lower():
            tag = 'EXIM_AUTH_FAIL'
        elif re.search(r'\bcwd=', line):
            tag = 'EXIM_CWD'
        elif ' <= ' in line:
            tag = 'EXIM_ENVIO'
        elif ' ** ' in line:
            tag = 'EXIM_REBOTE'
        else:
            return None
        return parse_syslog_date(line, now), tag, tag, None
    if source == 'Web':
        match = re.search(r'\[([^\]]+)\]\s+"([A-Z]+)\s+([^"\s]+)', line)
        if not match:
            return None
        stamp, method, uri = match.groups()
        prefix = line[:match.start()].split()
        connection = next((item for item in prefix[:2] if ip_key(item)), None)
        addresses = address_fields(connection, forwarded_header(line))
        return (parse_clf_date(stamp), 'WEB_POST' if method == 'POST' else 'WEB_ACCESS',
                '%s %s | %s' % (method, uri, address_summary(addresses)), addresses)
    if source == 'SSH':
        if not re.search(r'\bsshd(?:-session)?(?:\[\d+\])?:', line, re.I):
            return None
        return parse_syslog_date(line, now), 'SSH_AUTH', 'Evento sshd', None
    if source == 'Dovecot':
        if not re.search(r'\bdovecot(?:\[\d+\])?:', line, re.I):
            return None
        return parse_syslog_date(line, now), 'DOVECOT', 'Evento Dovecot', None
    tag = 'PANEL_ACTION' if re.search(r'access|system', os.path.basename(path)) else 'PANEL_LOGIN'
    return parse_cpanel_date(line, now), tag, tag, None


def main():
    epilog = (
        "Ejemplos de ejecución directa en terminal (One-liner):\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/07_suspicious_activity_correlator.py) --ip 198.51.100.2 --hours 24\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/07_suspicious_activity_correlator.py) --user cliente1 --domain cliente.com\n"
    )
    parser = argparse.ArgumentParser(
        description='07. Suspicious Activity Correlator — Cruzar IP, Cuenta, Archivos y Logs en una Misma Ventana',
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--server', choices=['cpanel', 'directadmin', 'generic', 'auto'], default='auto')
    parser.add_argument('--ip', help='Dirección IP sospechosa a correlacionar')
    parser.add_argument('--user', help='Usuario de la cuenta (cPanel / DirectAdmin / SSH)')
    parser.add_argument('--domain', help='Dominio involucrado')
    parser.add_argument('--hours', type=int, default=24, help='Ventana temporal en horas hacia atrás (def: 24)')
    parser.add_argument('--time', help='Marca de tiempo central de referencia ("YYYY-MM-DD HH:MM:SS")')
    parser.add_argument('--window-minutes', type=int, default=120, help='Ventana en minutos alrededor de --time (def: 120)')
    parser.add_argument('--docroot', help='Ruta del docroot de la cuenta para auditar mtime de archivos')
    parser.add_argument('--output', help='Ruta para guardar el reporte')
    parser.add_argument('--interactive', action='store_true', help='Modo interactivo')

    if len(sys.argv) == 1 and sys.stdin.isatty():
        print("=" * 70)
        print("  07. Suspicious Activity Correlator — Asistente de Inicio")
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

    server = args.server
    if args.interactive or server == 'auto':
        detected = detect_server_type()
        if args.interactive:
            server = prompt_server_type()
        else:
            server = detected if detected != 'unknown' else 'generic'

    ip_filter = args.ip.strip() if args.ip else None
    user_filter = args.user.strip() if args.user else None
    domain_filter = args.domain.lower().strip() if args.domain else None

    if not ip_filter and not user_filter and not domain_filter:
        if args.interactive and sys.stdin.isatty():
            ip_in = prompt("Ingresa la IP sospechosa (o Enter si filtrarás por usuario): ").strip()
            if ip_in:
                ip_filter = ip_in
            u_in = prompt("Ingresa el usuario de la cuenta (o Enter): ").strip()
            if u_in:
                user_filter = u_in
            d_in = prompt("Ingresa el dominio (o Enter): ").strip()
            if d_in:
                domain_filter = d_in

    if ip_filter and not ip_key(ip_filter):
        parser.error('IP inválida')
    if args.hours < 0 or args.window_minutes < 0:
        parser.error('La ventana temporal debe ser no negativa')
    now = dt.datetime.now()
    if args.time:
        try:
            t_ref = dt.datetime.strptime(args.time, '%Y-%m-%d %H:%M:%S')
            delta = dt.timedelta(minutes=args.window_minutes)
            t_start = t_ref - delta
            t_end = t_ref + delta
        except ValueError:
            print("[!] Formato de fecha inválido para --time. Usa: 'YYYY-MM-DD HH:MM:SS'", file=sys.stderr)
            sys.exit(1)
    else:
        t_end = now
        t_start = now - dt.timedelta(hours=args.hours)

    reference = t_end
    t_start, t_end = to_utc(t_start), to_utc(t_end)
    sources = {
        'Exim': ['/var/log/exim_mainlog', '/var/log/exim/mainlog', '/var/log/exim4/mainlog'],
        'Web': ['/var/log/apache2/access.log', '/var/log/nginx/access.log'],
        'Panel': [],
        'SSH': ['/var/log/secure', '/var/log/auth.log'],
        'Dovecot': ['/var/log/maillog', '/var/log/mail.log', '/var/log/dovecot.log'],
    }
    if server == 'cpanel':
        sources['Web'] = ['/etc/apache2/logs/domlogs/*', '/etc/apache2/logs/domlogs/*/*',
                          '/usr/local/apache/domlogs/*', '/usr/local/apache/domlogs/*/*']
        sources['Panel'] = ['/usr/local/cpanel/logs/login_log', '/usr/local/cpanel/logs/session_log',
                            '/usr/local/cpanel/logs/access_log', '/usr/local/cpanel/logs/dnsadmin_log']
    elif server == 'directadmin':
        sources['Web'] = ['/var/log/httpd/domains/*']
        sources['Panel'] = ['/var/log/directadmin/login.log', '/var/log/directadmin/system.log']

    timeline, errors, seen = [], [], set()
    target_ip = ip_key(ip_filter)
    for source in ('Exim', 'Web', 'Panel', 'SSH', 'Dovecot'):
        for path in log_paths(sources[source], errors, seen, include_rotations=True):
            if source == 'Web' and re.search(r'(?:^|[._-])(?:error|bytes)(?:[._-]|$)',
                                               os.path.basename(path), re.I):
                continue
            try:
                with open_log(path) as stream:
                    for line in stream:
                        raw = line.rstrip('\r\n')
                        event = classify_event(source, path, raw, reference)
                        if not event:
                            continue
                        stamp, tag, description, addresses = event
                        if stamp is None or not t_start <= stamp <= t_end:
                            continue
                        if addresses:
                            ips = [addresses['connection_ip'], addresses['origin_ip']] + addresses['proxy_ips']
                            ip_match = target_ip and any(ip_key(item) == target_ip for item in ips)
                        else:
                            ip_match = target_ip and contains_ip(raw, target_ip)
                        account_match = term_matches(raw, user_filter, r'[\w.-]')
                        domain_match = term_matches(raw, domain_filter, r'[\w.-]')
                        if source == 'Web' and domain_filter:
                            name = os.path.basename(path).lower()
                            stem = re.sub(r'(?:\.(?:gz|bz2|xz)|[.-]\d+(?:[-_.]\d+)*|\.old|\.bak|\.log|-ssl_log)+$', '', name)
                            domain_match = domain_match or stem == domain_filter
                        if (ip_filter or user_filter or domain_filter) and not (
                                ip_match or account_match or domain_match):
                            continue
                        timeline.append((stamp, tag, description, path, raw))
            except (IOError, OSError, EOFError, ValueError, zlib.error,
                    lzma.LZMAError if lzma is not None else IOError) as exc:
                errors.append('%s: %s' % (path, as_text(str(exc))))

    docroot = args.docroot
    if not docroot and user_filter and re.match(r'^[A-Za-z0-9_][A-Za-z0-9_.-]*\Z', user_filter):
        if server == 'cpanel':
            docroot = os.path.join('/home', user_filter, 'public_html')
        elif server == 'directadmin':
            docroot = os.path.join('/home', user_filter)
    if docroot and os.path.isdir(docroot):
        for root, _, names in os.walk(docroot):
            for name in names:
                path = os.path.join(root, name)
                try:
                    info = os.lstat(path)
                    if not stat.S_ISREG(info.st_mode):
                        continue
                    stamp = utc_from_timestamp(info.st_mtime)
                    if t_start <= stamp <= t_end:
                        timeline.append((stamp, 'FILE_MODIFIED', '%s (%d bytes)' %
                                         (path, info.st_size), path, None))
                except (IOError, OSError) as exc:
                    errors.append('%s: %s' % (path, as_text(str(exc))))

    timeline.sort(key=lambda event: (event[0], event[1], event[3]))
    groups = collections.OrderedDict()
    findings = ['Eventos correlacionados: %d' % len(timeline)]
    for stamp, tag, summary, path, raw in timeline[:50]:
        findings.append('%s UTC | %s | %s' % (stamp, tag, summary))
    if len(timeline) > 50:
        findings.append('Resumen limitado a los primeros 50 eventos.')
    for _, tag, _, path, raw in timeline:
        if raw is not None:
            groups.setdefault((tag, path), []).append(raw)
    evidence = []
    for (tag, path), lines in groups.items():
        evidence.extend(['', '%s | %s | %d registros (muestra de hasta 6)' % (tag, path, len(lines))])
        evidence.extend(lines[:6])
    evidence.extend('Lectura: %s' % error for error in errors)
    title = '%s | %s a %s UTC | IP: %s | Usuario: %s | Dominio: %s' % (
        server, t_start, t_end, ip_filter or '-', user_filter or '-', domain_filter or '-')
    emit(report('07. Suspicious Activity Correlator', title, findings, evidence), args.output)


if __name__ == '__main__':
    main()
