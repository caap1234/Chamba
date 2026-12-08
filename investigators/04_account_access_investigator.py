#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import print_function, absolute_import, division, unicode_literals
"""
04. Account Access Investigator
Plataformas: cPanel, WHM, DirectAdmin y SSH (Linux)
Uso:
  python3 04_account_access_investigator.py
  python3 04_account_access_investigator.py --server cpanel --user cuenta1 --days 3
  python3 04_account_access_investigator.py --server directadmin --ip 198.51.100.25
  python3 04_account_access_investigator.py --user root --days 1

Audita accesos exitosos y fallidos a paneles (cPanel, WHM, Webmail, DirectAdmin) y SSH.
Correlaciona access_log, session_log y login_log para identificar cómo se creó cada
sesión SSO, quién la originó (root, reseller, usuario, API, formulario path=form,
suplantación / possessed), IP de conexión vs proxy vs origen X-Forwarded-For, e
intentos fallidos relacionados. Genera notas independientes listas para IRIS SOC Abuse Sync.
"""

import argparse
import bz2
import collections
import datetime as dt
import glob
import gzip
import io
import os
import re
import socket
import subprocess
import sys
import time
import zlib

try:
    import lzma
    if not hasattr(lzma, 'open'):
        lzma = None
except ImportError:
    lzma = None

try:
    input = raw_input
except NameError:
    pass

MONTHS = {
    'Jan': 1, 'Feb': 2, 'Mar': 3, 'Apr': 4, 'May': 5, 'Jun': 6,
    'Jul': 7, 'Aug': 8, 'Sep': 9, 'Oct': 10, 'Nov': 11, 'Dec': 12
}

EPOCH = dt.datetime(1970, 1, 1)

# Regex compiladas
CPANEL_LOGIN_REGEX = re.compile(
    r'^\[([^\]]+)\]\s+\w+\s+\[([^\]]+)\]\s+(\S+)\s+-\s+(\S+)\s+"([^"]*)"\s+(.*)$'
)
CPANEL_SESSION_REGEX = re.compile(
    r'^\[([^\]]+)\]\s+\w+\s+\[([^\]]+)\]\s+(\S+)\s+(.*)$'
)
CPANEL_ACCESS_REGEX = re.compile(
    r'^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^"\s]+)(?:\s+HTTP/[0-9.]+)?"\s+(\d{3})\s+(\S+)(.*)$'
)
DA_LOGIN_REGEX = re.compile(
    r'^(\d{4}:\d\d:\d\d-\d\d:\d\d:\d\d)\s+ip=([^\s]+)\s+user=(\S+)\s+result=(successful|failed|success|failure)(.*)$',
    re.I
)
DA_LOGIN_V2_REGEX = re.compile(
    r"^(\d{4}:\d\d:\d\d-\d\d:\d\d:\d\d):\s+'([^']+)'\s+(successful|failed)\s+login\s+to\s+'([^']+)'(?:\s+via\s+'([^']+)')?(.*)$",
    re.I
)
DA_LOGIN_FAIL_ATTEMPTS_RE = re.compile(
    r"^(\d{4}:\d\d:\d\d-\d\d:\d\d:\d\d):\s+'([^']+)'\s+(\d+\s+failed\s+login\s+attempts?.*)$",
    re.I
)
DA_SYSTEM_DATE_REGEX = re.compile(r'^(\d{4}:\d\d:\d\d-\d\d:\d\d:\d\d):?\s+(.*)$')
DA_ACCESS_LOG_REGEX = re.compile(r'^(\d{2}/\d{2}/\d{4}:\d\d:\d\d:\d\d)\t([^\s]+)\s+([A-Z]+)\s+([^\s]+)(.*)$')

SSH_SYSLOG_PREFIX = r'^([A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+\S+\s+sshd\[\d+\]:\s+(.*)$'
SSH_ISO_PREFIX = r'^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+\S+\s+sshd\[\d+\]:\s+(.*)$'
SSH_SYSLOG_RE = re.compile(SSH_SYSLOG_PREFIX)
SSH_ISO_RE = re.compile(SSH_ISO_PREFIX)

SSH_ACCEPTED_MSG_RE = re.compile(
    r'^Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+([^\s]+)\s+port\s+\d+'
)
SSH_FAILED_MSG_RE = re.compile(
    r'^Failed\s+\S+\s+for\s+(?:invalid\s+user\s+)?(\S+)\s+from\s+([^\s]+)\s+port\s+\d+'
)
SSH_INVALID_USER_RE = re.compile(
    r'^Invalid\s+user\s+(\S+)\s+from\s+([^\s]+)(?:\s+port\s+\d+)?'
)

XFF_HEADER_RE = re.compile(r'X-Forwarded-For:\s*([^\r\n"\]]+)', re.I)
SESSION_LOG_TOKEN_RE = re.compile(r'(\b(?:NEW|PURGE|EXPIRED|CREATE)\s+[a-zA-Z0-9._-]+):([^\s,]+)')
CPSESS_RE = re.compile(r'(cpsess[0-9a-zA-Z]+)')
SESSION_KV_RE = re.compile(r'(session_id|session|sid|token|api_token|accesshash|key|pass|password|secret|auth)=([^&\s"\']+)', re.I)
AUTH_HEADER_RE = re.compile(r'(Authorization:\s*(?:Bearer|Basic|whm|cpanel)\s+)([^\r\n"\']+)', re.I)
COOKIE_RE = re.compile(r'((?:PHPSESSID|WHM_SESSION|cprelogin|cpsession|session)=)([^;\s"\']+)', re.I)


def setup_stdio():
    if sys.version_info[0] >= 3:
        if (getattr(sys.stdout, 'encoding', None) or '').lower() != 'utf-8' and hasattr(sys.stdout, 'buffer'):
            sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
        if (getattr(sys.stderr, 'encoding', None) or '').lower() != 'utf-8' and hasattr(sys.stderr, 'buffer'):
            sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')


def dt_to_epoch(d):
    return (d - EPOCH).total_seconds()


def local_utc_offset_seconds():
    if time.daylight and time.localtime().tm_isdst:
        return -time.altzone
    return -time.timezone


def normalize_to_local_naive(dt_naive, tz_str):
    if not dt_naive or not tz_str:
        return dt_naive
    tz_str = tz_str.strip()
    if tz_str == 'Z':
        offset_sec = 0
    else:
        m = re.match(r'^([+-])(\d\d):?(\d\d)$', tz_str)
        if not m:
            return dt_naive
        sign = 1 if m.group(1) == '+' else -1
        offset_sec = sign * (int(m.group(2)) * 3600 + int(m.group(3)) * 60)
    utc_dt = dt_naive - dt.timedelta(seconds=offset_sec)
    return utc_dt + dt.timedelta(seconds=local_utc_offset_seconds())


def is_valid_ip(ip_str):
    if not ip_str:
        return False
    ip_clean = ip_str.strip()
    if ip_clean.startswith('[') and ']' in ip_clean:
        ip_clean = ip_clean[1:ip_clean.index(']')]
    if '%' in ip_clean:
        ip_clean = ip_clean.split('%', 1)[0]
    try:
        socket.inet_aton(ip_clean)
        return ip_clean.count('.') == 3
    except socket.error:
        pass
    try:
        if hasattr(socket, 'inet_pton'):
            socket.inet_pton(socket.AF_INET6, ip_clean)
            return True
    except socket.error:
        pass
    return False


def normalize_ip(ip_str):
    if not ip_str:
        return ''
    s = ip_str.strip()
    if s.startswith('[') and ']' in s:
        s = s[1:s.index(']')]
    if s.startswith('::ffff:'):
        cand = s[7:]
        if is_valid_ip(cand):
            return cand
    return s


def is_private_or_loopback(ip_str):
    ip = normalize_ip(ip_str)
    if not is_valid_ip(ip):
        return False
    if ip.startswith('127.') or ip == '::1':
        return True
    if ip.startswith('10.') or ip.startswith('192.168.'):
        return True
    if ip.startswith('172.'):
        try:
            oct2 = int(ip.split('.')[1])
            return 16 <= oct2 <= 31
        except (ValueError, IndexError):
            return False
    if ip.lower().startswith('fc') or ip.lower().startswith('fd') or ip.lower().startswith('fe80:'):
        return True
    return False


def extract_ip_chain(peer_ip, line, ident_proxy=None):
    """
    Diferencia connection_ip (peer), proxy_ips y origin_ip reportado.
    No marca X-Forwarded-For como verificado únicamente porque el peer es privado/loopback;
    requiere corroboración en session_log/login_log.
    """
    conn_ip = normalize_ip(peer_ip) if is_valid_ip(peer_ip) else ''
    xff_ips = []
    m_xff = XFF_HEADER_RE.search(line)
    if m_xff:
        raw_parts = [p.strip() for p in m_xff.group(1).split(',')]
        for p in raw_parts:
            np = normalize_ip(p)
            if is_valid_ip(np):
                xff_ips.append(np)

    trusted_peer = is_private_or_loopback(conn_ip)
    origin_ip = conn_ip
    proxy_ips = []
    xff_verified = False

    if ident_proxy and ident_proxy != '-' and is_valid_ip(ident_proxy):
        norm_ident = normalize_ip(ident_proxy)
        if norm_ident and norm_ident != conn_ip:
            proxy_ips.append(norm_ident)

    if xff_ips:
        if trusted_peer:
            # Primer IP pública no privada de izquierda a derecha, o primera IP válida
            non_priv = [x for x in xff_ips if not is_private_or_loopback(x)]
            origin_ip = non_priv[0] if non_priv else xff_ips[0]
            for x in xff_ips:
                if x != origin_ip and x not in proxy_ips:
                    proxy_ips.append(x)
            if conn_ip and conn_ip not in proxy_ips:
                proxy_ips.append(conn_ip)
        else:
            # Peer externo: XFF no verificable (posible spoofing)
            for x in xff_ips:
                if x not in proxy_ips:
                    proxy_ips.append(x)

    return {
        'connection_ip': conn_ip or 'N/A',
        'proxy_ips': proxy_ips,
        'origin_ip': origin_ip or 'N/A',
        'xff_ips': xff_ips,
        'xff_trusted_proxy': trusted_peer,
        'xff_verified': xff_verified,
    }


def redact_sensitive(text):
    """Redacta tokens, session_id, cpsess y credenciales sin alterar estructura del log."""
    if not text:
        return text
    out = SESSION_LOG_TOKEN_RE.sub(r'\1:[REDACTED]', text)
    out = CPSESS_RE.sub('cpsess[REDACTED]', out)
    out = SESSION_KV_RE.sub(r'\1=[REDACTED]', out)
    out = AUTH_HEADER_RE.sub(r'\1[REDACTED]', out)
    out = COOKIE_RE.sub(r'\1[REDACTED]', out)
    return out


def run_cmd(args, timeout_sec=5):
    try:
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if sys.version_info[0] >= 3:
            try:
                stdout_b, stderr_b = proc.communicate(timeout=timeout_sec)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                return 1, '', 'timeout'
        else:
            stdout_b, stderr_b = proc.communicate()
        stdout_s = stdout_b.decode('utf-8', 'replace') if isinstance(stdout_b, bytes) else stdout_b
        stderr_s = stderr_b.decode('utf-8', 'replace') if isinstance(stderr_b, bytes) else stderr_b
        return proc.returncode, stdout_s, stderr_s
    except Exception as e:
        return 1, '', str(e)


def open_log_lines(path, errors=None):
    """Lee archivos planos, .gz, .bz2 y .xz en Python 2.7 y 3.6+."""
    if path.endswith('.gz'):
        try:
            fh = gzip.open(path, 'rb')
        except (OSError, IOError) as e:
            if errors is not None:
                errors.append("%s: %s" % (path, e))
            return
        try:
            for raw in fh:
                yield raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else raw
        except (OSError, IOError, EOFError, zlib.error) as e:
            if errors is not None:
                errors.append("%s: %s" % (path, e))
            return
        finally:
            try:
                fh.close()
            except Exception:
                pass
    elif path.endswith('.bz2'):
        try:
            fh = bz2.BZ2File(path, 'rb')
        except (OSError, IOError) as e:
            if errors is not None:
                errors.append("%s: %s" % (path, e))
            return
        try:
            for raw in fh:
                yield raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else raw
        except (OSError, IOError, EOFError) as e:
            if errors is not None:
                errors.append("%s: %s" % (path, e))
            return
        finally:
            try:
                fh.close()
            except Exception:
                pass
    elif path.endswith('.xz'):
        if lzma is not None:
            try:
                with lzma.open(path, 'rb') as fh:
                    for raw in fh:
                        yield raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else raw
                return
            except Exception as e:
                if errors is not None:
                    errors.append("%s: %s" % (path, e))
                return
        rc, out, err = run_cmd(['xz', '-dc', path], timeout_sec=15)
        if rc == 0:
            for l in out.splitlines():
                yield l + '\n'
        elif errors is not None:
            errors.append("%s: xz error (%s)" % (path, err.strip() or rc))
    else:
        try:
            with io.open(path, 'r', encoding='utf-8', errors='replace') as fh:
                for l in fh:
                    yield l
        except (OSError, IOError) as e:
            if errors is not None:
                errors.append("%s: %s" % (path, e))
            return


def get_log_files(patterns):
    """Descubre archivos activos, rotados y comprimidos deduplicados por realpath."""
    seen_real = set()
    files = []
    for pat in patterns:
        candidates = glob.glob(pat) + glob.glob(pat + '.*') + glob.glob(pat + '-*')
        parent = os.path.dirname(pat)
        base = os.path.basename(pat)
        archive_dir = os.path.join(parent, 'archive')
        if os.path.isdir(archive_dir):
            candidates.extend(glob.glob(os.path.join(archive_dir, base + '*')))
        for f in candidates:
            if not os.path.isfile(f):
                continue
            if f.endswith('.offset') or f.endswith('.idx'):
                continue
            rp = os.path.realpath(f)
            if rp in seen_real:
                continue
            seen_real.add(rp)
            files.append(f)
    return sorted(files, key=lambda x: (os.path.getmtime(x) if os.path.exists(x) else 0, x))


def parse_cpanel_date(date_str):
    if not date_str:
        return None
    # ISO: 2026-11-02 16:04:03 [-0600]
    m_iso = re.search(r'(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?', date_str)
    if m_iso:
        try:
            base = dt.datetime(int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3)),
                               int(m_iso.group(4)), int(m_iso.group(5)), int(m_iso.group(6)))
            return normalize_to_local_naive(base, m_iso.group(7))
        except ValueError:
            pass
    # cPanel access_log numérico: 11/02/2026:16:04:03 -0000 (MM/DD/YYYY o DD/MM/YYYY)
    m_num = re.search(r'(\d{1,2})/(\d{1,2})/(\d{4}):(\d\d):(\d\d):(\d\d)\s*(Z|[+-]\d\d:?\d\d)?', date_str)
    if m_num:
        p1, p2, year, hh, mm, ss, tz = m_num.groups()
        v1, v2 = int(p1), int(p2)
        if v1 > 12:
            day, mon = v1, v2
        else:
            mon, day = v1, v2
        try:
            base = dt.datetime(int(year), mon, day, int(hh), int(mm), int(ss))
            return normalize_to_local_naive(base, tz)
        except ValueError:
            pass
    # CLF: 02/Nov/2026:16:04:03 -0000
    m_clf = re.search(r'(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d\d):(\d\d):(\d\d)\s*(Z|[+-]\d\d:?\d\d)?', date_str)
    if m_clf:
        day, mon, year, hh, mm, ss, tz = m_clf.groups()
        month = MONTHS.get(mon.capitalize())
        if month:
            try:
                base = dt.datetime(int(year), month, int(day), int(hh), int(mm), int(ss))
                return normalize_to_local_naive(base, tz)
            except ValueError:
                pass
    return None


def parse_syslog_date(date_str, now, ref_dt=None):
    try:
        parts = date_str.split()
        month = MONTHS.get(parts[0].capitalize())
        if not month:
            return None
        day = int(parts[1])
        clock = parts[2]
        anchor = ref_dt or now
        cand = dt.datetime.strptime('%04d-%02d-%02d %s' % (anchor.year, month, day, clock), '%Y-%m-%d %H:%M:%S')
        if cand > anchor + dt.timedelta(days=1):
            cand = cand.replace(year=cand.year - 1)
        return cand
    except Exception:
        return None


def detect_server_type():
    if os.path.isdir('/usr/local/cpanel'):
        return 'cpanel'
    if os.path.isdir('/usr/local/directadmin') or os.path.isdir('/var/log/directadmin'):
        return 'directadmin'
    return 'generic'


def prompt_server_type():
    detected = detect_server_type()
    print("=" * 70)
    print("  04. Account Access Investigator — Selección de Servidor")
    print("=" * 70)
    if detected != 'generic':
        print("[*] Servidor detectado automáticamente: %s" % detected.upper())
        choice = input("¿Deseas continuar con '%s'? [S/n]: " % detected).strip().lower()
        if choice in ('', 's', 'si', 'y', 'yes'):
            return detected

    while True:
        print("\nSelecciona el entorno de logs:")
        print("  1) cPanel & WHM (/usr/local/cpanel/logs/)")
        print("  2) DirectAdmin (/var/log/directadmin/)")
        print("  3) SSH / Linux Genérico (/var/log/secure o /var/log/auth.log)")
        sel = input("Opción [1-3]: ").strip()
        if sel == '1':
            return 'cpanel'
        elif sel == '2':
            return 'directadmin'
        elif sel == '3':
            return 'generic'
        print("[!] Opción inválida. Intenta nuevamente.")


def classify_cpanel_auth_mechanism(service, request_uri, extra_text):
    """Identifica mecanismo de sesión/acceso: SSO, form, root, reseller, API, possessed."""
    combined = '%s %s %s' % (service or '', request_uri or '', extra_text or '')
    low = combined.lower()
    tags = []

    if re.search(r'\bpossessed=(?:1|true|yes)\b|\bpossessed\s+by\b|\bimpersonat', low):
        tags.append('possessed/suplantación')
    if 'path=form' in low or 'handle_form_login' in low or ('/login' in low and ('post' in low or 'login_only' in low)):
        tags.append('form (path=form)' if 'path=form' in low else 'form')
    if 'sso' in low or 'create_user_session' in low or 'xfer' in low or 'login_session' in low:
        tags.append('SSO')
    if '/json-api/' in low or '/xml-api/' in low or '/execute/' in low or 'api_token' in low or 'accesshash' in low or 'whm-api' in low:
        tags.append('API')
    if 'whostmgrd' in low:
        tags.append('WHM')
    elif 'webmaild' in low:
        tags.append('Webmail')
    elif 'cpaneld' in low:
        tags.append('cPanel')

    return tags if tags else ['panel']


def extract_actors_from_cpanel(user_field, extra_text):
    """Distingue actor originador vs cuenta efectiva (root, reseller, possessed)."""
    effective_user = (user_field or '').strip()
    actor_user = effective_user
    low = (extra_text or '').lower()
    is_possessed = bool(re.search(r'\bpossessed=(?:1|true|yes)\b|\bpossessed\s+by\b|\bimpersonat', low))

    m_poss = re.search(r'(?:possessed\s+by\s+|impersonat(?:ed|ing)\s+by\s+|origin_user=|creator=|actor=)([a-zA-Z0-9._-]+)', extra_text or '', re.I)
    if m_poss:
        actor_user = m_poss.group(1)
    elif is_possessed and 'root' in low and effective_user and effective_user.lower() != 'root':
        actor_user = 'root'

    role = 'user'
    if actor_user.lower() == 'root':
        role = 'root'
    elif actor_user and effective_user and actor_user.lower() != effective_user.lower():
        role = 'reseller/admin'

    return actor_user or '(desconocido)', effective_user or '(desconocido)', role


def matches_ip_filter(target_ip, ip_info, line):
    if not target_ip:
        return True
    t = normalize_ip(target_ip)
    if ip_info:
        return t in (ip_info['origin_ip'], ip_info['connection_ip'])
    return bool(re.search(r'(?:^|[^0-9a-fA-F:.])%s(?:$|[^0-9a-fA-F:.])' % re.escape(t), line))

def matches_user_filter(target_user, actor_user, effective_user):
    if not target_user:
        return True
    tu = target_user.lower()
    return (actor_user and actor_user.lower() == tu) or (effective_user and effective_user.lower() == tu)


def format_ip_label(ip_info):
    conn = ip_info['connection_ip']
    orig = ip_info['origin_ip']
    if ip_info['xff_ips']:
        if ip_info.get('xff_verified') and orig != conn:
            return "%s [peer=%s, XFF verificado]" % (orig, conn)
        if ip_info.get('xff_trusted_proxy') and orig != conn:
            return "%s [peer=%s, XFF reportado vía proxy local]" % (orig, conn)
        return "%s [XFF=%s no verificado]" % (conn, ','.join(ip_info['xff_ips']))
    return conn


def main():
    setup_stdio()
    epilog = (
        "Ejemplos de ejecución directa en terminal (One-liner):\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/04_account_access_investigator.py) --user cliente1 --days 7\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/04_account_access_investigator.py) --ip 198.51.100.25\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/04_account_access_investigator.py) --user root --days 3\n"
    )
    parser = argparse.ArgumentParser(
        description='04. Account Access Investigator — Auditoría Forense de Logins, SSO y Sesiones en cPanel, WHM, DirectAdmin y SSH',
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--server', choices=['cpanel', 'directadmin', 'generic', 'auto'], default='auto')
    parser.add_argument('--user', help='Filtrar por usuario cPanel / DirectAdmin / SSH (actor o cuenta efectiva)')
    parser.add_argument('--ip', help='Filtrar por IP de origen o conexión')
    parser.add_argument('--days', type=int, default=7, help='Días hacia atrás a investigar (def: 7)')
    parser.add_argument('--output', help='Ruta para guardar el reporte')
    parser.add_argument('--interactive', action='store_true', help='Ejecutar en modo interactivo')

    if len(sys.argv) == 1 and sys.stdin.isatty():
        print("=" * 70)
        print("  04. Account Access Investigator — Asistente de Inicio")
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

    args = parser.parse_args()

    server = args.server
    if args.interactive:
        server = prompt_server_type()
    elif server == 'auto':
        server = detect_server_type()

    target_user = args.user.strip() if args.user else None
    target_ip = args.ip.strip() if args.ip else None

    now = dt.datetime.now()
    since = (now - dt.timedelta(days=args.days)) if args.days > 0 else None

    panel_login_logs = []
    panel_session_logs = []
    panel_access_logs = []
    ssh_logs = get_log_files(['/var/log/secure', '/var/log/auth.log'])

    if server == 'cpanel':
        panel_login_logs = get_log_files(['/usr/local/cpanel/logs/login_log'])
        panel_session_logs = get_log_files(['/usr/local/cpanel/logs/session_log'])
        panel_access_logs = get_log_files(['/usr/local/cpanel/logs/access_log'])
    elif server == 'directadmin':
        panel_login_logs = get_log_files(['/var/log/directadmin/login.log'])
        panel_access_logs = get_log_files(['/var/log/directadmin/system.log', '/var/log/directadmin/security.log'])

    # Contadores y estructuras de correlación
    successful_panel_logins = collections.Counter()
    failed_panel_logins = collections.Counter()
    sso_and_session_events = collections.Counter()
    successful_ssh_logins = collections.Counter()
    failed_ssh_logins = collections.Counter()
    admin_actions = collections.Counter()
    denied_actions = collections.Counter()
    ip_origin_activity = collections.Counter()
    ip_conn_activity = collections.Counter()

    # Mapa de sesiones correlacionadas por cpsess / session_id y por (usuario, IP)
    session_map = {}
    corroborated_ips_by_user = collections.defaultdict(set)
    session_events_by_user = collections.defaultdict(list)
    unknown_sessions = set()
    read_errors = []

    raw_login_events = []
    raw_session_events = []
    raw_access_events = []
    raw_ssh_events = []

    files_read_login = 0
    files_read_session = 0
    files_read_access = 0
    files_read_ssh = 0

    # 1. Parsear login_log (cPanel o DirectAdmin) — registrar IPs corroboradas antes de filtrar
    if server == 'cpanel':
        for path in panel_login_logs:
            files_read_login += 1
            for raw_line in open_log_lines(path, errors=read_errors):
                line_exact = raw_line.rstrip('\r\n')
                m = CPANEL_LOGIN_REGEX.match(line_exact)
                if not m:
                    continue
                date_str, service, peer_ip, user_f, req_str, tail = m.groups()
                t_log = parse_cpanel_date(date_str)
                if since and t_log and t_log < since:
                    continue

                ip_info = extract_ip_chain(peer_ip, line_exact)
                actor, eff_user, role = extract_actors_from_cpanel(user_f, tail + ' ' + req_str)

                # Precedencia estricta: FAILED/FAILURE/DEFERRED/DENIED antes que LOGIN/SUCCESS
                tail_up = tail.upper()
                is_fail = bool(re.search(r'\b(?:FAILED|FAILURE|DENIED|INVALID|DEFERRED)\b', tail_up))
                is_success = (not is_fail) and bool(re.search(r'\b(?:SUCCESS|AUTHENTICATED|NEW\s+SESSION|LOGIN)\b', tail_up))
                if not is_fail and not is_success:
                    continue

                mechs = classify_cpanel_auth_mechanism(service, req_str, tail)
                if is_success:
                    if ip_info['origin_ip'] != 'N/A':
                        corroborated_ips_by_user[eff_user.lower()].add(ip_info['origin_ip'])
                        corroborated_ips_by_user[actor.lower()].add(ip_info['origin_ip'])
                    if ip_info['connection_ip'] != 'N/A':
                        corroborated_ips_by_user[eff_user.lower()].add(ip_info['connection_ip'])

                m_sess = CPSESS_RE.search(line_exact)
                if m_sess and is_success:
                    sid = m_sess.group(1)
                    session_map.setdefault(sid, {'actor': actor, 'effective': eff_user, 'role': role, 'mechs': set(), 'origins': set(), 'actions': 0})
                    session_map[sid]['mechs'].update(mechs)
                    session_map[sid]['origins'].add(ip_info['origin_ip'])

                if not matches_user_filter(target_user, actor, eff_user):
                    continue
                if not matches_ip_filter(target_ip, ip_info, line_exact):
                    continue

                if ip_info['xff_ips'] and ip_info['xff_trusted_proxy']:
                    if ip_info['origin_ip'] in corroborated_ips_by_user.get(eff_user.lower(), set()):
                        ip_info['xff_verified'] = True

                mech_str = ','.join(mechs)
                ip_lbl = format_ip_label(ip_info)

                ip_origin_activity[ip_info['origin_ip']] += 1
                ip_conn_activity[ip_info['connection_ip']] += 1

                actor_lbl = "%s -> %s (%s)" % (actor, eff_user, role) if actor != eff_user else "%s (%s)" % (eff_user, role)
                key = "%s [%s] desde %s" % (actor_lbl, mech_str, ip_lbl)
                if is_success:
                    successful_panel_logins[key] += 1
                else:
                    failed_panel_logins[key] += 1

                raw_login_events.append((dt_to_epoch(t_log) if t_log else 0, line_exact))

    elif server == 'directadmin':
        for path in panel_login_logs:
            files_read_login += 1
            for raw_line in open_log_lines(path, errors=read_errors):
                line_exact = raw_line.rstrip('\r\n')
                m = DA_LOGIN_REGEX.match(line_exact)
                m2 = DA_LOGIN_V2_REGEX.match(line_exact) if not m else None
                m3 = DA_LOGIN_FAIL_ATTEMPTS_RE.match(line_exact) if (not m and not m2) else None
                if m:
                    date_str, peer_ip, user_f, res, tail = m.groups()
                    if '|' in user_f:
                        actor, eff_user = user_f.split('|', 1)
                        role = 'reseller/admin (login_as)'
                    else:
                        actor, eff_user, role = user_f, user_f, 'user'
                    is_success = 'success' in res.lower()
                elif m2:
                    date_str, peer_ip, res, eff_user, via_actor, tail = m2.groups()
                    actor = via_actor or eff_user
                    role = 'reseller/admin (via)' if via_actor and via_actor != eff_user else ('root' if actor.lower() == 'admin' else 'user')
                    is_success = res.lower() == 'successful'
                elif m3:
                    date_str, peer_ip, tail = m3.groups()
                    actor, eff_user, role, is_success = '(desconocido)', '(desconocido)', 'user', False
                else:
                    continue

                try:
                    t_log = dt.datetime.strptime(date_str, '%Y:%m:%d-%H:%M:%S')
                except ValueError:
                    continue
                if since and t_log < since:
                    continue

                ip_info = extract_ip_chain(peer_ip, line_exact)
                if not matches_user_filter(target_user, actor, eff_user):
                    continue
                if not matches_ip_filter(target_ip, ip_info, line_exact):
                    continue

                ip_origin_activity[ip_info['origin_ip']] += 1
                ip_conn_activity[ip_info['connection_ip']] += 1
                actor_lbl = "%s -> %s (%s)" % (actor, eff_user, role) if actor != eff_user else eff_user
                key = "%s desde %s" % (actor_lbl, format_ip_label(ip_info))
                if is_success:
                    successful_panel_logins[key] += 1
                else:
                    failed_panel_logins[key] += 1

                raw_login_events.append((dt_to_epoch(t_log), line_exact))

    # 2. Parsear session_log (cPanel SSO, possessed, API, form, creación/cierre de sesiones)
    # Se construye el mapa completo de sesiones y corroboración ANTES de filtrar por usuario/IP.
    if server == 'cpanel':
        for path in panel_session_logs:
            files_read_session += 1
            for raw_line in open_log_lines(path, errors=read_errors):
                line_exact = raw_line.rstrip('\r\n')
                m = CPANEL_SESSION_REGEX.match(line_exact)
                if not m:
                    continue
                date_str, service, peer_ip, body = m.groups()
                t_log = parse_cpanel_date(date_str)
                if since and t_log and t_log < since:
                    continue

                ip_info = extract_ip_chain(peer_ip, line_exact)
                m_user = re.search(r'\b(?:user|account)=([a-zA-Z0-9._-]+)|\b(?:NEW|PURGE|EXPIRED|CREATE)\s+([a-zA-Z0-9._-]+):', body, re.I)
                user_f = (m_user.group(1) or m_user.group(2)) if m_user else ''
                actor, eff_user, role = extract_actors_from_cpanel(user_f, body)

                mechs = classify_cpanel_auth_mechanism(service, '', body)
                if ip_info['origin_ip'] != 'N/A':
                    corroborated_ips_by_user[eff_user.lower()].add(ip_info['origin_ip'])
                    corroborated_ips_by_user[actor.lower()].add(ip_info['origin_ip'])
                if ip_info['connection_ip'] != 'N/A':
                    corroborated_ips_by_user[eff_user.lower()].add(ip_info['connection_ip'])

                session_events_by_user[eff_user.lower()].append({
                    'epoch': dt_to_epoch(t_log) if t_log else 0,
                    'actor': actor,
                    'effective': eff_user,
                    'role': role,
                    'ip': ip_info['origin_ip'],
                    'mechs': mechs,
                })

                m_sess = CPSESS_RE.search(line_exact)
                if m_sess:
                    sid = m_sess.group(1)
                    session_map.setdefault(sid, {'actor': actor, 'effective': eff_user, 'role': role, 'mechs': set(), 'origins': set(), 'actions': 0})
                    if actor != eff_user and session_map[sid]['effective'] == eff_user:
                        session_map[sid].update(actor=actor, role=role)
                    session_map[sid]['mechs'].update(mechs)
                    session_map[sid]['origins'].add(ip_info['origin_ip'])

                if target_user and not matches_user_filter(target_user, actor, eff_user):
                    if not re.search(r'\b%s\b' % re.escape(target_user), line_exact, re.I):
                        continue
                if not matches_ip_filter(target_ip, ip_info, line_exact):
                    continue

                if ip_info['xff_ips'] and ip_info['xff_trusted_proxy']:
                    if ip_info['origin_ip'] in corroborated_ips_by_user.get(eff_user.lower(), set()):
                        ip_info['xff_verified'] = True

                ip_origin_activity[ip_info['origin_ip']] += 1
                ip_conn_activity[ip_info['connection_ip']] += 1
                actor_lbl = "%s -> %s (%s)" % (actor, eff_user, role) if actor != eff_user else "%s (%s)" % (eff_user, role)
                sso_and_session_events["%s [%s] desde %s" % (actor_lbl, ','.join(mechs), format_ip_label(ip_info))] += 1
                raw_session_events.append((dt_to_epoch(t_log) if t_log else 0, line_exact))

    # 3. Parsear access_log (cPanel) o system.log/security.log (DirectAdmin)
    if server == 'cpanel':
        for path in panel_access_logs:
            files_read_access += 1
            for raw_line in open_log_lines(path, errors=read_errors):
                line_exact = raw_line.rstrip('\r\n')
                m_acc = CPANEL_ACCESS_REGEX.match(line_exact)
                if not m_acc:
                    continue
                peer_ip, ident_proxy, user_acc, date_str, method, uri, status_str, _, rest = m_acc.groups()
                t_acc = parse_cpanel_date(date_str)
                if since and t_acc and t_acc < since:
                    continue

                status_code = int(status_str)
                ip_info = extract_ip_chain(peer_ip, line_exact, ident_proxy=ident_proxy)
                actor, eff_user, role = extract_actors_from_cpanel(user_acc, uri + ' ' + rest)
                m_sess = CPSESS_RE.search(uri)
                sid = m_sess.group(1) if m_sess else None
                session = session_map.get(sid)
                if session and session['effective'].lower() != eff_user.lower():
                    session = None
                if session and actor == eff_user:
                    actor, role = session['actor'], session['role']
                elif actor == eff_user and eff_user.lower() in session_events_by_user and t_acc:
                    # Correlación por usuario + IP + ventana temporal si session_log no trae cpsess
                    acc_ep = dt_to_epoch(t_acc)
                    for sev in reversed(session_events_by_user[eff_user.lower()]):
                        if 0 <= (acc_ep - sev['epoch']) <= 86400 and sev['ip'] in (ip_info['origin_ip'], ip_info['connection_ip']):
                            actor, role = sev['actor'], sev['role']
                            break

                # Corroborar XFF con session_log/login_log
                if ip_info['xff_ips'] and ip_info['xff_trusted_proxy']:
                    if ip_info['origin_ip'] in corroborated_ips_by_user.get(eff_user.lower(), set()) or \
                       ip_info['origin_ip'] in corroborated_ips_by_user.get(actor.lower(), set()):
                        ip_info['xff_verified'] = True

                if not matches_user_filter(target_user, actor, eff_user):
                    continue
                if not matches_ip_filter(target_ip, ip_info, line_exact):
                    continue

                mechs = classify_cpanel_auth_mechanism('', uri, rest)
                if session:
                    session['mechs'].update(mechs)
                    session['origins'].add(ip_info['origin_ip'])
                    session['actions'] += 1
                elif sid:
                    unknown_sessions.add(sid)

                sensitive = bool(re.search(
                    r'(?:fileman|upload|email|passwd|password|mysql|cron|terminal|backup|create_user_session|sso|path=form|login|api|'
                    r'zoneedit|mass_edit_zone|parse_zone|add_zone_record|edit_zone_record|remove_zone_record|delete_zone_record|'
                    r'savezone|resetzone|addsubdomain|delsubdomain|addaddondomain|deladdondomain|addparkeddomain|unpark|'
                    r'execute/dns/|execute/subdomain/|execute/addondomain/|execute/parkeddomain/)',
                    uri + ' ' + rest, re.I
                ))
                if not sensitive and not target_user and not target_ip:
                    continue

                ip_origin_activity[ip_info['origin_ip']] += 1
                ip_conn_activity[ip_info['connection_ip']] += 1

                clean_uri = redact_sensitive(uri.split('?')[0])
                login_note = " [solicitud login HTTP %d - no confirma autenticación]" % status_code if (
                    '/login' in clean_uri.lower() and 200 <= status_code < 300
                ) else ""
                lbl = "[%s] %s %s (%d)%s [%s] (%s)" % (
                    eff_user, method, clean_uri, status_code, login_note, ','.join(mechs), format_ip_label(ip_info)
                )
                if 200 <= status_code < 400:
                    admin_actions[lbl] += 1
                else:
                    denied_actions[lbl] += 1

                raw_access_events.append((dt_to_epoch(t_acc) if t_acc else 0, line_exact))

    elif server == 'directadmin':
        for path in panel_access_logs:
            files_read_access += 1
            for raw_line in open_log_lines(path, errors=read_errors):
                line_exact = raw_line.rstrip('\r\n')
                m_da = DA_SYSTEM_DATE_REGEX.match(line_exact)
                if not m_da:
                    continue
                date_str, body = m_da.groups()
                try:
                    t_acc = dt.datetime.strptime(date_str, '%Y:%m:%d-%H:%M:%S')
                except ValueError:
                    continue
                if since and t_acc < since:
                    continue

                m_ip = re.search(r'\bip=([^\s]+)', body)
                ip_info = extract_ip_chain(m_ip.group(1) if m_ip else '', line_exact)
                m_u = re.search(r'\buser=([^\s]+)', body)
                u_acc = m_u.group(1) if m_u else ''

                if target_user and u_acc.lower() != target_user.lower() and not re.search(r'\b%s\b' % re.escape(target_user), body, re.I):
                    continue
                if not matches_ip_filter(target_ip, ip_info, line_exact):
                    continue

                if re.search(r'(?:CMD_FILE_MANAGER|CMD_EMAIL|CMD_PASSWD|CMD_ACCOUNT|CMD_LOGIN_KEYS|login_as|API)', body, re.I):
                    admin_actions[redact_sensitive(body[:100])] += 1
                    raw_access_events.append((dt_to_epoch(t_acc), line_exact))

    # 4. Parsear SSH Logins (secure / auth.log, syslog e ISO)
    for path in ssh_logs:
        files_read_ssh += 1
        try:
            file_ref_dt = dt.datetime.fromtimestamp(os.path.getmtime(path))
        except OSError:
            file_ref_dt = now
        for raw_line in open_log_lines(path, errors=read_errors):
            line_exact = raw_line.rstrip('\r\n')
            m_line = SSH_SYSLOG_RE.match(line_exact)
            t_ssh = None
            msg = None
            if m_line:
                t_ssh = parse_syslog_date(m_line.group(1), now, ref_dt=file_ref_dt)
                msg = m_line.group(2)
            else:
                m_iso = SSH_ISO_RE.match(line_exact)
                if m_iso:
                    t_ssh = parse_cpanel_date(m_iso.group(1))
                    msg = m_iso.group(2)

            if not msg:
                continue
            if since and t_ssh and t_ssh < since:
                continue

            m_acc = SSH_ACCEPTED_MSG_RE.match(msg)
            if m_acc:
                auth_type, u_ssh, peer_ip = m_acc.groups()
                ip_info = extract_ip_chain(peer_ip, '')
                if target_user and u_ssh.lower() != target_user.lower():
                    continue
                if not matches_ip_filter(target_ip, ip_info, line_exact):
                    continue
                ip_origin_activity[ip_info['origin_ip']] += 1
                successful_ssh_logins["%s vía %s (desde %s)" % (u_ssh, auth_type, ip_info['origin_ip'])] += 1
                raw_ssh_events.append((dt_to_epoch(t_ssh) if t_ssh else 0, line_exact))
                continue

            m_fail = SSH_FAILED_MSG_RE.match(msg) or SSH_INVALID_USER_RE.match(msg)
            if m_fail:
                u_ssh, peer_ip = m_fail.groups()
                ip_info = extract_ip_chain(peer_ip, '')
                if target_user and u_ssh.lower() != target_user.lower():
                    continue
                if not matches_ip_filter(target_ip, ip_info, line_exact):
                    continue
                ip_origin_activity[ip_info['origin_ip']] += 1
                failed_ssh_logins["%s (desde %s)" % (u_ssh, ip_info['origin_ip'])] += 1
                raw_ssh_events.append((dt_to_epoch(t_ssh) if t_ssh else 0, line_exact))

    # Ordenar evidencia cronológicamente
    raw_login_events.sort(key=lambda x: x[0])
    raw_session_events.sort(key=lambda x: x[0])
    raw_access_events.sort(key=lambda x: x[0])
    raw_ssh_events.sort(key=lambda x: x[0])

    # Sesiones activas (w -h)
    current_sessions = []
    rc_w, out_w, _ = run_cmd(['w', '-h'], timeout_sec=5)
    if rc_w == 0 and out_w:
        for l in out_w.splitlines():
            if not l.strip():
                continue
            if target_user and not re.search(r'(?:^|\s)%s(?:\s|$)' % re.escape(target_user), l, re.I):
                continue
            if target_ip and target_ip not in l:
                continue
            current_sessions.append(l)

    # Construir Reporte Estandarizado para IRIS SOC Abuse Sync
    out = []
    out.append("=" * 80)
    out.append("FUENTE / HERRAMIENTA: 04. Account Access Investigator (%s)" % server.upper())
    out.append("TÍTULO / RESUMEN: Auditoría de accesos, SSO, sesiones y autenticación (%s a %s)" % (
        since.strftime('%Y-%m-%d %H:%M:%S') if since else 'Inicio de logs', now.strftime('%Y-%m-%d %H:%M:%S')
    ))
    out.append("=" * 80)
    if target_user:
        out.append("Filtro usuario objetivo: %s" % target_user)
    if target_ip:
        out.append("Filtro IP objetivo: %s" % target_ip)
    out.append("Archivos leídos -> login: %d | session: %d | access/system: %d | ssh: %d" % (
        files_read_login, files_read_session, files_read_access, files_read_ssh
    ))
    if read_errors:
        out.append("Advertencias/Errores de lectura (%d): %s" % (len(read_errors), "; ".join(read_errors[:5])))

    out.append("\nHALLAZGOS PRINCIPALES:")
    out.append("  Logins Exitosos a Panel:              %d" % sum(successful_panel_logins.values()))
    out.append("  Logins Fallidos a Panel:              %d" % sum(failed_panel_logins.values()))
    out.append("  Eventos SSO / Session Log:            %d" % sum(sso_and_session_events.values()))
    out.append("  Sesiones Correlacionadas (cpsess):    %d" % len(session_map))
    out.append("  Sesiones sin origen determinado:      %d" % len(unknown_sessions))
    out.append("  Acciones Panel Permitidas (2xx/3xx):  %d" % sum(admin_actions.values()))
    out.append("  Acciones Panel Denegadas (4xx/5xx):   %d" % sum(denied_actions.values()))
    out.append("  Logins Exitosos SSH:                  %d" % sum(successful_ssh_logins.values()))
    out.append("  Intentos Fallidos SSH:                %d" % sum(failed_ssh_logins.values()))

    def add_counter_block(title, counter, unit='eventos', limit=20):
        out.append("\n" + title)
        out.append("-" * len(title))
        if not counter:
            out.append("Sin registros.")
            return
        for k, v in counter.most_common(limit):
            out.append("{0:>8} {1} {2}".format(v, unit, k))

    out.append("\n" + "=" * 80)
    out.append("DETALLES FORENSES Y CORRELACIÓN")
    out.append("=" * 80)
    add_counter_block("LOGINS EXITOSOS A PANEL", successful_panel_logins, 'accesos')
    add_counter_block("LOGINS FALLIDOS A PANEL", failed_panel_logins, 'fallos')
    add_counter_block("ORIGEN DE SESIONES / SSO / SUPLANTACIÓN (session_log)", sso_and_session_events, 'eventos')
    add_counter_block("ACCIONES ADMINISTRATIVAS PERMITIDAS (2xx/3xx)", admin_actions, 'acciones')
    add_counter_block("ACCIONES DENEGADAS / ERRORES (4xx/5xx)", denied_actions, 'denegadas')
    add_counter_block("LOGINS EXITOSOS SSH", successful_ssh_logins, 'accesos')
    add_counter_block("INTENTOS FALLIDOS SSH", failed_ssh_logins, 'intentos')
    add_counter_block("TOP IPs DE ORIGEN VERIFICADAS / CONEXIÓN", ip_origin_activity, 'eventos')

    if session_map:
        out.append("\nCORRELACIÓN DE SESIONES (actor vs cuenta efectiva)")
        out.append("-" * 50)
        for sid, info in list(session_map.items())[:15]:
            out.append("  [cpsess_redacted] actor=%s | cuenta=%s | rol=%s | origen=%s | vía=%s | acciones=%d" % (
                info['actor'], info['effective'], info['role'],
                ','.join(sorted(info['origins'])), ','.join(sorted(info['mechs'])), info['actions']
            ))

    if current_sessions:
        out.append("\nSESIONES ACTIVAS EN EL SISTEMA (w -h):")
        for s in current_sessions:
            out.append("  " + redact_sensitive(s))

    # Notas independientes por fuente para bitácora IRIS SOC Abuse Sync (logs crudos exactos, sin numeración)
    out.append("\n" + "=" * 80)
    out.append("NOTAS INDEPENDIENTES PARA BITÁCORA IRIS SOC ABUSE SYNC (LOGS CRUDOS EXACTOS)")
    out.append("Nota: Cada bloque corresponde a una fuente independiente; los tokens/cpsess fueron redactados.")
    out.append("=" * 80)

    def emit_iris_note(source_name, summary_title, findings_text, raw_items, max_items):
        out.append("\n--- [NOTA IRIS] Fuente: %s ---" % source_name)
        out.append("Título / Resumen: %s" % summary_title)
        out.append("Hallazgos: %s" % findings_text)
        out.append("Evidencia cruda:")
        if not raw_items:
            out.append("(Sin registros para los filtros aplicados)")
            return
        for _, raw_line in raw_items[-max_items:]:
            out.append(redact_sensitive(raw_line))

    emit_iris_note(
        "Panel Login Log (%s)" % ('login_log' if server == 'cpanel' else 'DA login.log'),
        "Autenticaciones a panel%s" % (" para %s" % target_user if target_user else ""),
        "Exitosos=%d | Fallidos=%d" % (sum(successful_panel_logins.values()), sum(failed_panel_logins.values())),
        raw_login_events,
        10
    )
    emit_iris_note(
        "Panel Session Log (cPanel session_log)" if server == 'cpanel' else "Panel Session Tracking",
        "Creación de sesiones SSO / Form / API / Possessed",
        "Eventos de sesión=%d | Sesiones correlacionadas=%d" % (sum(sso_and_session_events.values()), len(session_map)),
        raw_session_events,
        10
    )
    emit_iris_note(
        "Panel Access Log (%s)" % ('access_log' if server == 'cpanel' else 'DA system.log/security.log'),
        "Actividad administrativa y peticiones HTTP al panel",
        "Permitidas (2xx/3xx)=%d | Denegadas (4xx/5xx)=%d" % (sum(admin_actions.values()), sum(denied_actions.values())),
        raw_access_events,
        15
    )
    emit_iris_note(
        "SSH Daemon (secure / auth.log)",
        "Accesos e intentos fallidos SSH",
        "Exitosos=%d | Fallidos=%d" % (sum(successful_ssh_logins.values()), sum(failed_ssh_logins.values())),
        raw_ssh_events,
        10
    )

    out.append("\n" + "=" * 80)
    out.append("FIN DEL REPORTE")
    out.append("=" * 80)

    result_text = "\n".join(out) + "\n"

    if args.output:
        try:
            with io.open(args.output, 'w', encoding='utf-8') as fh:
                fh.write(result_text)
            print("[+] Reporte guardado en: %s" % args.output)
        except (OSError, IOError) as e:
            print("[!] Error al guardar archivo: %s" % e, file=sys.stderr)
            print(result_text.encode('utf-8') if sys.version_info[0] == 2 else result_text)
    else:
        print(result_text.encode('utf-8') if sys.version_info[0] == 2 else result_text)


if __name__ == '__main__':
    main()
