#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import print_function, absolute_import, division, unicode_literals
"""
10. DNS & Subdomain Changes Investigator
Plataformas: cPanel & WHM (y DirectAdmin)
Uso:
  python3 10_dns_subdomain_changes_investigator.py
  python3 10_dns_subdomain_changes_investigator.py --domain misitio.com
  python3 10_dns_subdomain_changes_investigator.py --user wikumxco --date 2026-10-15
  python3 10_dns_subdomain_changes_investigator.py --search telsurpagos
  python3 10_dns_subdomain_changes_investigator.py --days 30 --exclude-ip 72.249.55.

Audita cambios en zonas DNS, creación/eliminación de subdominios, dominios adicionales
y alias en logs de cPanel (access_log, dnsadmin_log, archive/) y DirectAdmin (system.log).
Diferencia solicitudes, redirecciones (3xx), consultas de solo lectura, errores (4xx/5xx)
y operaciones confirmadas, ordenadas cronológicamente y listas para IRIS SOC Abuse Sync.
"""

import argparse
import bz2
import collections
import datetime as dt
import glob
import gzip
import io
import json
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
    import urllib.request as urllib_request
    import urllib.parse as urllib_parse
except ImportError:
    import urllib2 as urllib_request
    import urlparse as urllib_parse

try:
    from urllib.parse import unquote as url_unquote
except ImportError:
    from urllib import unquote as url_unquote

try:
    input = raw_input
except NameError:
    pass

MONTHS = {
    'Jan': 1, 'Feb': 2, 'Mar': 3, 'Apr': 4, 'May': 5, 'Jun': 6,
    'Jul': 7, 'Aug': 8, 'Sep': 9, 'Oct': 10, 'Nov': 11, 'Dec': 12
}

EPOCH = dt.datetime(1970, 1, 1)

CPANEL_LOG_REGEX = re.compile(
    r'^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^"\s]+)(?:\s+HTTP/[0-9.]+)?"\s+(\d{3})\s+(\S+)(.*)$'
)
DA_SYSTEM_DATE_REGEX = re.compile(r'^(\d{4}:\d\d:\d\d-\d\d:\d\d:\d\d):?\s+(.*)$')

DNS_KEYWORDS_REGEX = re.compile(
    r'(?:mass_edit_zone|parse_zone|add_zone_record|edit_zone_record|remove_zone_record|delete_zone_record|'
    r'edit_zone|savezone|addzone|removezone|killdns|resetzone|reset_zone|addsubdomain|create_subdomain|delsubdomain|delete_subdomain|'
    r'addaddondomain|create_addon_domain|adddomain|deladdondomain|delete_addon_domain|'
    r'addparkeddomain|create_parked_domain|delparkeddomain|delete_parked_domain|unpark|park|'
    r'fetchzone_records|fetchzone|dumpzone|listzones|get_zone|list_subdomains|list_parked|list_addons|'
    r'ZoneEdit|execute/DNS/|execute/SubDomain/|execute/AddonDomain/|execute/ParkedDomain/|'
    r'CMD_SUBDOMAIN|CMD_DNS_ADMIN|CMD_DNS_CONTROL|CMD_DOMAIN)',
    re.I
)

XFF_HEADER_RE = re.compile(r'X-Forwarded-For:\s*([^\r\n"\]]+)', re.I)
CPSESS_RE = re.compile(r'(cpsess[0-9a-zA-Z]+)')
SESSION_KV_RE = re.compile(r'(session_id|session|sid|token|api_token|accesshash|key|pass|password|secret|auth)=([^&\s"\']+)', re.I)
AUTH_HEADER_RE = re.compile(r'(Authorization:\s*(?:Bearer|Basic|whm|cpanel)\s+)([^\r\n"\']+)', re.I)
COOKIE_RE = re.compile(r'((?:PHPSESSID|WHM_SESSION|cprelogin|cpsession|session)=)([^;\s"\']+)', re.I)

GEO_CACHE = {}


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


def extract_ip_chain(peer_ip, line):
    conn_ip = normalize_ip(peer_ip) if is_valid_ip(peer_ip) else ''
    xff_ips = []
    m_xff = XFF_HEADER_RE.search(line)
    if m_xff:
        for p in m_xff.group(1).split(','):
            np = normalize_ip(p)
            if is_valid_ip(np):
                xff_ips.append(np)

    trusted_peer = is_private_or_loopback(conn_ip)
    origin_ip = conn_ip
    proxy_ips = []
    xff_verified = False

    if xff_ips:
        if trusted_peer:
            non_priv = [x for x in xff_ips if not is_private_or_loopback(x)]
            origin_ip = non_priv[0] if non_priv else xff_ips[0]
            proxy_ips = [x for x in xff_ips if x != origin_ip]
            if conn_ip and conn_ip not in proxy_ips:
                proxy_ips.append(conn_ip)
        else:
            proxy_ips = list(xff_ips)

    return {
        'connection_ip': conn_ip or 'N/A',
        'proxy_ips': proxy_ips,
        'origin_ip': origin_ip or 'N/A',
        'xff_ips': xff_ips,
        'xff_trusted_proxy': trusted_peer,
        'xff_verified': xff_verified,
    }


def redact_sensitive(text):
    if not text:
        return text
    out = CPSESS_RE.sub('cpsess[REDACTED]', text)
    out = SESSION_KV_RE.sub(r'\1=[REDACTED]', out)
    out = AUTH_HEADER_RE.sub(r'\1[REDACTED]', out)
    out = COOKIE_RE.sub(r'\1[REDACTED]', out)
    return out


def run_cmd(args, timeout_sec=10):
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


def query_ip_info(ip_addr, allow_geo=True):
    if not allow_geo or not is_valid_ip(ip_addr) or is_private_or_loopback(ip_addr):
        if is_private_or_loopback(ip_addr):
            return {'isp': 'IP Privada / Local', 'org': 'Local', 'countryCode': 'LOCAL'}
        return {}
    if ip_addr in GEO_CACHE:
        return GEO_CACHE[ip_addr]
    try:
        url = "http://ip-api.com/json/%s?fields=status,country,countryCode,isp,org,as,query" % ip_addr
        req = urllib_request.Request(url, headers={'User-Agent': 'Neubox-DNS-Investigator/1.0'})
        resp = urllib_request.urlopen(req, timeout=3)
        try:
            data = json.loads(resp.read().decode('utf-8', 'replace'))
            if data.get('status') == 'success':
                GEO_CACHE[ip_addr] = data
                return data
        finally:
            resp.close()
    except Exception:
        pass
    GEO_CACHE[ip_addr] = {}
    return {}


def detect_server_type():
    if os.path.isdir('/usr/local/cpanel'):
        return 'cpanel'
    if os.path.isdir('/var/log/directadmin') or os.path.isdir('/usr/local/directadmin'):
        return 'directadmin'
    return 'cpanel'


def parse_cpanel_date(date_str):
    if not date_str:
        return None
    m_iso = re.search(r'(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?', date_str)
    if m_iso:
        try:
            base = dt.datetime(int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3)),
                               int(m_iso.group(4)), int(m_iso.group(5)), int(m_iso.group(6)))
            return normalize_to_local_naive(base, m_iso.group(7))
        except ValueError:
            pass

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


def get_log_files(include_archive=True, since_dt=None, patterns=('access_log*', 'dnsadmin_log*'), include_da=True):
    seen_real = set()
    paths = []
    cpanel_dir = '/usr/local/cpanel/logs'
    if os.path.isdir(cpanel_dir):
        for pat in patterns:
            for f in glob.glob(os.path.join(cpanel_dir, pat)):
                if os.path.isfile(f) and not f.endswith(('.offset', '.lock', '.state')):
                    paths.append(f)
        if include_archive:
            archive_dir = os.path.join(cpanel_dir, 'archive')
            if os.path.isdir(archive_dir):
                for pat in patterns:
                    for f in glob.glob(os.path.join(archive_dir, pat)):
                        if os.path.isfile(f) and not f.endswith(('.offset', '.lock', '.state')):
                            paths.append(f)

    da_dir = '/var/log/directadmin'
    if include_da and os.path.isdir(da_dir):
        for f in glob.glob(os.path.join(da_dir, 'system.log*')):
            if os.path.isfile(f):
                paths.append(f)

    dedup = []
    for p in paths:
        rp = os.path.realpath(p)
        if rp not in seen_real:
            seen_real.add(rp)
            dedup.append(p)

    if since_dt:
        cutoff = dt_to_epoch(since_dt - dt.timedelta(days=2))
        filtered = []
        for p in dedup:
            try:
                if os.path.getmtime(p) >= cutoff:
                    filtered.append(p)
                    continue
                fname = os.path.basename(p)
                m_ym = re.search(r'(?:access_log|dnsadmin_log)-(\d{4})-(\d{1,2})', fname)
                if m_ym:
                    yr, mo = int(m_ym.group(1)), int(m_ym.group(2))
                    if (yr > since_dt.year) or (yr == since_dt.year and mo >= since_dt.month):
                        filtered.append(p)
                        continue
                m_mdy = re.search(r'(?:access_log|dnsadmin_log)-(\d{1,2})(?:-\d{1,2})?-(\d{4})', fname)
                if m_mdy:
                    mo, yr = int(m_mdy.group(1)), int(m_mdy.group(2))
                    if (yr > since_dt.year) or (yr == since_dt.year and mo >= since_dt.month):
                        filtered.append(p)
                        continue
                m_txt = re.search(r'(?:access_log|dnsadmin_log)-([A-Za-z]{3})-(\d{4})', fname)
                if m_txt:
                    mo = MONTHS.get(m_txt.group(1).capitalize(), 0)
                    yr = int(m_txt.group(2))
                    if mo > 0 and ((yr > since_dt.year) or (yr == since_dt.year and mo >= since_dt.month)):
                        filtered.append(p)
                        continue
            except OSError:
                filtered.append(p)
        dedup = filtered

    return sorted(dedup, key=lambda x: (os.path.getmtime(x) if os.path.exists(x) else 0, x))


def classify_action(uri, method='GET'):
    """
    Clasifica la operación DNS/dominio devolviendo (etiqueta, categoria).
    categoria in ('MUTATION', 'QUERY')
    """
    u = uri.lower()
    # 1. Consultas de solo lectura primero
    if any(k in u for k in ('fetchzone_records', 'fetchzone', 'dumpzone', 'listzones', 'get_zone', 'parse_zone', 'list_subdomains', 'list_parked', 'list_addons')):
        return 'CONSULTA / RECONOCIMIENTO DE ZONA', 'QUERY'

    # 2. Mutaciones específicas (orden correcto: unpark/del* antes que park/add*)
    if 'add_zone_record' in u:
        return 'CREACIÓN REGISTRO DNS (ZoneEdit)', 'MUTATION'
    if 'edit_zone_record' in u:
        return 'EDICIÓN REGISTRO DNS', 'MUTATION'
    if 'remove_zone_record' in u or 'delete_zone_record' in u:
        return 'ELIMINACIÓN REGISTRO DNS', 'MUTATION'
    if 'mass_edit_zone' in u:
        return 'EDICIÓN MASIVA DE ZONA DNS (Zone Editor)', 'MUTATION'
    if 'addzone' in u:
        return 'CREACIÓN DE ZONA DNS (dnsadmin)', 'MUTATION'
    if 'removezone' in u or 'killdns' in u:
        return 'ELIMINACIÓN DE ZONA DNS (dnsadmin)', 'MUTATION'
    if 'savezone' in u or 'edit_zone' in u:
        return 'GUARDAR / MODIFICAR ZONA DNS', 'MUTATION'
    if 'resetzone' in u or 'reset_zone' in u:
        return 'RESTABLECER ZONA DNS (RESET)', 'MUTATION'
    if 'delsubdomain' in u or 'delete_subdomain' in u:
        return 'ELIMINACIÓN DE SUBDOMINIO', 'MUTATION'
    if 'addsubdomain' in u or 'create_subdomain' in u:
        return 'CREACIÓN DE SUBDOMINIO', 'MUTATION'
    if 'deladdondomain' in u or 'delete_addon_domain' in u:
        return 'ELIMINACIÓN DOMINIO ADICIONAL', 'MUTATION'
    if 'addaddondomain' in u or 'create_addon_domain' in u or 'adddomain' in u:
        return 'CREACIÓN DE DOMINIO ADICIONAL', 'MUTATION'
    if 'unpark' in u or 'delparkeddomain' in u or 'delete_parked_domain' in u:
        return 'ELIMINACIÓN DOMINIO APARCADO', 'MUTATION'
    if 'addparkeddomain' in u or 'create_parked_domain' in u or re.search(r'\bpark\b', u):
        return 'CREACIÓN DOMINIO APARCADO (ALIAS)', 'MUTATION'
    if 'cmd_subdomain' in u:
        return ('DIRECTADMIN: SUBDOMINIO', 'MUTATION' if method.upper() == 'POST' else 'QUERY')
    if 'cmd_dns' in u:
        return ('DIRECTADMIN: DNS CONTROL', 'MUTATION' if method.upper() == 'POST' else 'QUERY')

    if method.upper() == 'GET' and not any(k in u for k in ('add', 'del', 'edit', 'remove', 'save', 'reset', 'create')):
        return 'CONSULTA PANEL DNS / DOMINIO', 'QUERY'
    return 'SOLICITUD DNS / DOMINIO', 'MUTATION'


def classify_outcome(status_code, category, source_kind='access_log'):
    """
    Diferencia operaciones confirmadas, redirecciones, consultas y errores.
    """
    if source_kind == 'dnsadmin_log':
        return 'CONFIRMED'
    if 300 <= status_code < 400:
        return 'REDIRECT'
    if status_code >= 400:
        return 'FAILED'
    if category == 'QUERY':
        return 'QUERY'
    if 200 <= status_code < 300:
        return 'REQUEST_2XX'
    return 'OTHER'


def extract_parameters(uri):
    params = {}
    if '?' in uri:
        try:
            qs = urllib_parse.parse_qs(uri.split('?', 1)[1])
            for k in ['domain', 'name', 'type', 'address', 'ttl', 'subdomain', 'rootdomain', 'cname', 'txtdata', 'exchange']:
                if k in qs and qs[k]:
                    params[k] = qs[k][0]
            # Contar múltiples registros en mass_edit_zone si vienen como add/edit/remove
            rec_types = []
            for k in ('add', 'edit', 'remove'):
                if k in qs:
                    for raw_val in qs[k]:
                        try:
                            parsed = json.loads(raw_val)
                            if isinstance(parsed, dict) and parsed.get('record_type'):
                                rec_types.append(str(parsed.get('record_type')).upper())
                        except Exception:
                            pass
            if rec_types:
                params['_multi_types'] = rec_types
        except Exception:
            pass
    return params


def domain_matches_target(target, decoded_line_lower, dom, rec_name, fqdn):
    if not target:
        return True
    target = target.lower().strip().rstrip('.')
    dom = (dom or '').lower().strip().rstrip('.')
    rec_name = (rec_name or '').lower().strip().rstrip('.')
    fqdn = (fqdn or '').lower().strip().rstrip('.')

    if target in (fqdn, dom, rec_name):
        return True
    if '.' in target:
        if fqdn and (fqdn == target or fqdn.endswith('.' + target) or target.endswith('.' + fqdn)):
            return True
        if dom and rec_name:
            reconstructed = ('%s.%s' % (rec_name, dom)).rstrip('.')
            if reconstructed == target:
                return True
        if dom and target.endswith('.' + dom):
            prefix = target[:-len(dom) - 1]
            if prefix and prefix == rec_name:
                return True
    else:
        if target == rec_name or (dom and target == dom):
            return True
    return bool(re.search(r'(?:^|[^a-z0-9.-])%s(?:$|[^a-z0-9.-])' % re.escape(target), decoded_line_lower))


def load_userdomains_map(path='/etc/userdomains'):
    mapping = {}
    if os.path.isfile(path):
        try:
            with io.open(path, 'r', encoding='utf-8', errors='replace') as fh:
                for line in fh:
                    line = line.strip()
                    if line.startswith('#') or ':' not in line:
                        continue
                    d, u = line.split(':', 1)
                    d_norm = d.strip().lower().rstrip('.')
                    u_norm = u.strip()
                    if d_norm and u_norm:
                        mapping[d_norm] = u_norm
        except (OSError, IOError):
            pass
    return mapping


def lookup_domain_owner(domain, mapping=None):
    if not domain:
        return None
    domain = domain.lower().strip().rstrip('.')
    if mapping is None:
        mapping = load_userdomains_map()
    if domain in mapping:
        return mapping[domain]
    parts = domain.split('.')
    for i in range(1, len(parts) - 1):
        parent = '.'.join(parts[i:])
        if parent in mapping:
            return mapping[parent]
    return None


def extract_soa_serial(content):
    if not content:
        return None
    # Multi-line or single-line SOA: <name> [ttl] [IN] SOA <mname> <rname> ( <serial> ... )
    m_soa = re.search(
        r'\bSOA\s+\S+\s+\S+\s*(?:\(\s*)?(\d{6,12})\b',
        content,
        re.I | re.S
    )
    if m_soa:
        return m_soa.group(1)
    m_ser = re.search(r'(\d{8,10})\s*;\s*[Ss]erial', content)
    if m_ser:
        return m_ser.group(1)
    return None


def parse_zone_records(zonedata, zone_name):
    """
    Parsea registros BIND de zonedata (SAVEZONE o .db).
    Devuelve (records_list, soa_serial).
    Cada registro: {'fqdn': str, 'name': str, 'ttl': str, 'rtype': str, 'value': str, 'raw': str}
    """
    if not zonedata:
        return [], None
    zone_clean = (zone_name or '').lower().strip().rstrip('.')
    serial = extract_soa_serial(zonedata)
    records = []
    default_ttl = ''
    in_soa_parens = False
    last_owner = zone_clean
    rr_types = set(['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'NS', 'PTR', 'CAA', 'SPF'])

    for raw_line in zonedata.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(';'):
            continue
        if in_soa_parens:
            if ')' in line:
                in_soa_parens = False
            continue
        if line.upper().startswith('$TTL'):
            parts = line.split()
            if len(parts) >= 2:
                default_ttl = parts[1]
            continue
        if line.startswith('$'):
            continue

        # Strip inline comment outside quotes
        no_comment = re.sub(r'\s+;.*$', '', line) if '"' not in line else line
        tokens = no_comment.split()
        if not tokens:
            continue

        if 'SOA' in [t.upper() for t in tokens]:
            if '(' in no_comment and ')' not in no_comment:
                in_soa_parens = True
            continue

        idx = 0
        # Si la línea original empieza con espacio/tab, hereda owner anterior
        if raw_line[:1] in (' ', '\t'):
            owner_tok = last_owner
        else:
            owner_tok = tokens[0]
            idx = 1

        ttl = default_ttl
        while idx < len(tokens):
            tok_up = tokens[idx].upper()
            if tok_up in ('IN', 'CH', 'HS'):
                idx += 1
                continue
            if tokens[idx].isdigit() or re.match(r'^\d+[smhdwSMHDW]$', tokens[idx]):
                ttl = tokens[idx]
                idx += 1
                continue
            break

        if idx >= len(tokens):
            continue
        rtype = tokens[idx].upper()
        if rtype not in rr_types:
            continue
        value = ' '.join(tokens[idx + 1:]).strip()
        if not value:
            continue

        owner_clean = owner_tok.lower().strip()
        if owner_clean == '@' or owner_clean == zone_clean + '.':
            fqdn = zone_clean
            rel_name = '@'
        elif owner_clean.endswith('.'):
            fqdn = owner_clean.rstrip('.')
            rel_name = fqdn[:-len(zone_clean) - 1] if zone_clean and fqdn.endswith('.' + zone_clean) else fqdn
        elif zone_clean:
            if owner_clean == zone_clean or owner_clean.endswith('.' + zone_clean):
                fqdn = owner_clean
                rel_name = '@' if owner_clean == zone_clean else owner_clean[:-len(zone_clean) - 1]
            else:
                fqdn = '%s.%s' % (owner_clean, zone_clean)
                rel_name = owner_clean
        else:
            fqdn = owner_clean
            rel_name = owner_clean
        last_owner = owner_tok

        records.append({
            'fqdn': fqdn,
            'name': rel_name,
            'ttl': ttl or '-',
            'rtype': rtype,
            'value': value,
            'raw': line,
        })
    return records, serial


def diff_zone_records(prev_records, curr_records):
    """
    Compara dos versiones consecutivas de registros de una zona.
    Devuelve dict con 'added', 'removed', 'modified'.
    """
    prev_map = collections.defaultdict(set)
    curr_map = collections.defaultdict(set)
    for r in prev_records:
        prev_map[(r['fqdn'], r['rtype'])].add((r['ttl'], r['value']))
    for r in curr_records:
        curr_map[(r['fqdn'], r['rtype'])].add((r['ttl'], r['value']))

    added = []
    removed = []
    modified = []

    all_keys = sorted(set(prev_map.keys()) | set(curr_map.keys()))
    for key in all_keys:
        fqdn, rtype = key
        p_vals = prev_map.get(key, set())
        c_vals = curr_map.get(key, set())
        if not p_vals and c_vals:
            for ttl, val in sorted(c_vals):
                added.append({'fqdn': fqdn, 'rtype': rtype, 'ttl': ttl, 'value': val})
        elif p_vals and not c_vals:
            for ttl, val in sorted(p_vals):
                removed.append({'fqdn': fqdn, 'rtype': rtype, 'ttl': ttl, 'value': val})
        elif p_vals != c_vals:
            # Si ambos tienen 1 entrada y cambió valor/TTL -> modificado; si múltiples -> diff puntual
            if len(p_vals) == 1 and len(c_vals) == 1:
                p_ttl, p_val = next(iter(p_vals))
                c_ttl, c_val = next(iter(c_vals))
                modified.append({
                    'fqdn': fqdn, 'rtype': rtype,
                    'old_ttl': p_ttl, 'old_value': p_val,
                    'ttl': c_ttl, 'value': c_val,
                })
            else:
                for ttl, val in sorted(c_vals - p_vals):
                    added.append({'fqdn': fqdn, 'rtype': rtype, 'ttl': ttl, 'value': val})
                for ttl, val in sorted(p_vals - c_vals):
                    removed.append({'fqdn': fqdn, 'rtype': rtype, 'ttl': ttl, 'value': val})

    return {'added': added, 'removed': removed, 'modified': modified}


def parse_dnsadmin_line(line_exact):
    """
    Parsea líneas de dnsadmin_log incluyendo SAVEZONE zone=...&zonedata=...
    y operaciones legacy (add_zone_record, fetchzone_records, etc.).
    """
    m_op = re.search(r'\b(SAVEZONE|ADDZONE|REMOVEZONE|KILLDNS|RESETZONE)\b\s+(.*)$', line_exact, re.I)
    if not m_op:
        # Fallback para otros eventos dnsadmin_log (ej. add_zone_record, fetchzone_records)
        m_dom = re.search(r'(?:^|[&\s])(?:zone|domain)=([^&\s]+)', line_exact, re.I)
        zone = url_unquote(m_dom.group(1)).lower().strip().rstrip('.') if m_dom else ''
        return {
            'op': line_exact,
            'zone': zone,
            'zonedata': '',
            'records': [],
            'serial': None,
            'ok': True,
            'status_msg': 'OK',
        }
    op = m_op.group(1).upper()
    rest = m_op.group(2)

    m_zone = re.search(r'(?:^|[&\s])zone=([^&\s]+)', rest, re.I)
    zone = url_unquote(m_zone.group(1)).lower().strip().rstrip('.') if m_zone else ''

    zonedata = ''
    m_zd = re.search(r'(?:^|[&\s])zonedata=([^\s]+)', rest, re.I)
    if m_zd:
        zonedata = url_unquote(m_zd.group(1).replace('+', ' '))

    # Resultado final en dnsadmin_log: "1: OK" o "0: error"
    m_res = re.search(r'\b([01]):\s*(.+?)\s*$', line_exact)
    ok = True
    status_msg = 'OK'
    if m_res:
        ok = (m_res.group(1) == '1')
        status_msg = m_res.group(2).strip()

    records, serial = parse_zone_records(zonedata, zone) if zonedata else ([], None)
    return {
        'op': op,
        'zone': zone,
        'zonedata': zonedata,
        'records': records,
        'serial': serial,
        'ok': ok,
        'status_msg': status_msg,
    }


def inspect_physical_zone_file(domain, target_search=None):
    info = {'file_exists': False, 'path': None, 'zone_domain': None, 'mtime': None, 'serial': None, 'serial_date': None, 'records': []}
    if not domain:
        return info
    domain = domain.lower().strip().rstrip('.')
    cand_domains = [domain]
    parts = domain.split('.')
    for i in range(1, len(parts) - 1):
        cand_domains.append('.'.join(parts[i:]))

    found_path = None
    found_domain = None
    for d in cand_domains:
        for p in ['/var/named/%s.db' % d, '/var/named/chroot/var/named/%s.db' % d]:
            if os.path.isfile(p):
                found_path = p
                found_domain = d
                break
        if found_path:
            break

    if not found_path:
        return info

    info['file_exists'] = True
    info['path'] = found_path
    info['zone_domain'] = found_domain
    try:
        st = os.stat(found_path)
        info['mtime'] = dt.datetime.fromtimestamp(st.st_mtime)
        with io.open(found_path, 'r', encoding='utf-8', errors='replace') as fh:
            content = fh.read()
        serial_str = extract_soa_serial(content)
        if serial_str:
            info['serial'] = serial_str
            if len(serial_str) >= 8:
                try:
                    info['serial_date'] = "%04d-%02d-%02d (Rev %s)" % (
                        int(serial_str[0:4]), int(serial_str[4:6]), int(serial_str[6:8]), serial_str[8:]
                    )
                except Exception:
                    pass
        search_terms = []
        if found_domain and domain != found_domain and domain.endswith('.' + found_domain):
            sub_prefix = domain[:-len(found_domain) - 1]
            if sub_prefix:
                search_terms.append(sub_prefix)
                search_terms.append(sub_prefix.split('.')[0])
        if target_search:
            search_terms.append(target_search)

        for zline in content.splitlines():
            zline_s = zline.strip()
            if not zline_s or zline_s.startswith(';') or zline_s.startswith('$'):
                continue
            if search_terms:
                if any(re.search(r'(?:^|\s|\.)' + re.escape(sterm) + r'(?:\s|\.|$)', zline_s, re.I) for sterm in search_terms):
                    info['records'].append(zline_s)
            else:
                if re.search(r'\sIN\s+(?:A|AAAA|CNAME|MX|TXT|SRV|NS)\s', zline_s, re.I):
                    info['records'].append(zline_s)
    except Exception:
        pass
    return info


def parse_date_filter(date_filter):
    if not date_filter:
        return None
    m_ymd = re.match(r'^(\d{4})[/-](\d{1,2})[/-](\d{1,2})$', date_filter.strip())
    if m_ymd:
        return ('YMD', int(m_ymd.group(1)), int(m_ymd.group(2)), int(m_ymd.group(3)))
    m_mdy = re.match(r'^(\d{1,2})/(\d{1,2})/(\d{4})$', date_filter.strip())
    if m_mdy:
        return ('YMD', int(m_mdy.group(3)), int(m_mdy.group(1)), int(m_mdy.group(2)))
    m_md = re.match(r'^(\d{1,2})[/-](\d{1,2})$', date_filter.strip())
    if m_md:
        return ('MD', None, int(m_md.group(1)), int(m_md.group(2)))
    return ('RAW', date_filter.strip())


def event_matches_date_filter(event_dt, parsed_df):
    if not parsed_df:
        return True
    if not event_dt:
        return False
    kind = parsed_df[0]
    if kind == 'YMD':
        return (event_dt.year == parsed_df[1] and event_dt.month == parsed_df[2] and event_dt.day == parsed_df[3])
    if kind == 'MD':
        return (event_dt.month == parsed_df[2] and event_dt.day == parsed_df[3])
    return parsed_df[1] in event_dt.strftime('%Y-%m-%d %H:%M:%S')


def check_user_lastlogin(username, parsed_df=None, since_dt=None, target_ip=None, exclude_ips=None):
    exclude_ips = exclude_ips or []
    results = []
    if not username:
        return results
    cand_homes = glob.glob('/home*/%s/.lastlogin' % username)
    if not cand_homes:
        cand_homes = ['/home/%s/.lastlogin' % username]

    for lastlogin_path in cand_homes:
        if not os.path.isfile(lastlogin_path):
            continue
        for raw_line in open_log_lines(lastlogin_path):
            line_exact = raw_line.rstrip('\r\n')
            if not line_exact.strip():
                continue
            m_ip = re.search(r'\b([0-9a-fA-F:.]+)\b', line_exact)
            ip = ''
            for tok in re.findall(r'[0-9a-fA-F:.]+', line_exact):
                if is_valid_ip(tok):
                    ip = normalize_ip(tok)
                    break
            if not ip:
                continue
            if any(ip.startswith(ex) for ex in exclude_ips):
                continue
            if target_ip and normalize_ip(target_ip) != ip:
                continue

            m_date = re.search(r'(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})', line_exact)
            ev_dt = parse_cpanel_date(m_date.group(1)) if m_date else None
            if parsed_df and not event_matches_date_filter(ev_dt, parsed_df):
                continue
            if since_dt and ev_dt and ev_dt < since_dt:
                continue

            results.append({
                'user': username,
                'ip': ip,
                'dt': ev_dt,
                'date_str': m_date.group(1) if m_date else 'Fecha no disponible',
                'raw': line_exact,
                'source_file': lastlogin_path
            })
    results.sort(key=lambda x: dt_to_epoch(x['dt']) if x['dt'] else 0)
    return results


def main():
    setup_stdio()
    epilog = (
        "Ejemplos de ejecución directa en terminal (One-liner):\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/10_dns_subdomain_changes_investigator.py)\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/10_dns_subdomain_changes_investigator.py) --domain misitio.com\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/10_dns_subdomain_changes_investigator.py) --user wikumxco --date 2026-10-15\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/10_dns_subdomain_changes_investigator.py) --search telsurpagos\n"
        "  python3 <(curl -sL https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/10_dns_subdomain_changes_investigator.py) --days 15\n"
    )

    parser = argparse.ArgumentParser(
        description='10. DNS & Subdomain Changes Investigator — Auditoría Forense de Zonas DNS, Subdominios, Alias y .lastlogin',
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--domain', help='Dominio o subdominio objetivo (ej. empresa.com o sub.empresa.com)')
    parser.add_argument('--user', help='Usuario de cPanel a auditar (ej. wikumxco)')
    parser.add_argument('--ip', help='Filtrar por IP sospechosa de origen o conexión')
    parser.add_argument('--search', help='Buscar término libre en logs (ej. telsurpagos, mass_edit_zone)')
    parser.add_argument('--date', help='Filtrar por fecha específica (ej. 2026-10-15 o 10/15/2026 o 10/15)')
    parser.add_argument('--days', type=int, default=30, help='Días hacia atrás a investigar (def: 30, 0 para todo el historial)')
    parser.add_argument('--exclude-ip', default='72.249.55.', help='IPs o prefijos a omitir separados por coma (def: 72.249.55.)')
    parser.add_argument('--no-archive', action='store_true', help='No inspeccionar logs archivados en /usr/local/cpanel/logs/archive/')
    parser.add_argument('--check-lastlogin', action='store_true', help='Consultar siempre /home/usuario/.lastlogin')
    parser.add_argument('--no-geo', action='store_true', help='Desactivar consultas externas de geolocalización IP')
    parser.add_argument('--limit', type=int, default=200, help='Límite de eventos/fragmentos a mostrar (def: 200)')
    parser.add_argument('--output', help='Ruta para guardar el reporte en disco')
    parser.add_argument('--interactive', action='store_true', help='Ejecutar en modo interactivo guiado')

    if len(sys.argv) == 1 and sys.stdin.isatty():
        print("=" * 75)
        print("  10. DNS & Subdomain Changes Investigator — Asistente de Inicio")
        print("=" * 75)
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

    raw_exclude = args.exclude_ip.strip()
    if raw_exclude.lower() in ('none', 'no', '0', ''):
        exclude_ips = []
    else:
        exclude_ips = [x.strip() for x in raw_exclude.split(',') if x.strip()]

    target_domain = (args.domain or '').strip().lower().rstrip('/')
    target_user = (args.user or '').strip().lower()
    target_ip = (args.ip or '').strip()
    search_term = (args.search or '').strip()
    date_filter = (args.date or '').strip()

    if args.interactive:
        print("\n" + "-" * 75)
        print(" CONFIGURACIÓN INTERACTIVA DE AUDITORÍA FORENSE:")
        print("-" * 75)
        inp_dom = input("Dominio o subdominio objetivo [Enter para todos]: ").strip()
        if inp_dom:
            target_domain = inp_dom.lower().rstrip('/')
        inp_user = input("Usuario cPanel [Enter para todos]: ").strip()
        if inp_user:
            target_user = inp_user.lower()
        inp_srch = input("Término o registro a buscar [Enter para omitir]: ").strip()
        if inp_srch:
            search_term = inp_srch
        inp_ip = input("IP específica a rastrear [Enter para omitir]: ").strip()
        if inp_ip:
            target_ip = inp_ip
        inp_date = input("Fecha específica (ej. 2026-10-15 o 10/15) [Enter para usar días]: ").strip()
        if inp_date:
            date_filter = inp_date
        if not date_filter:
            inp_days = input("Días hacia atrás [def: 30, 0 para todo]: ").strip()
            if inp_days.isdigit():
                args.days = int(inp_days)
        inp_ex = input("IPs a excluir [def: 72.249.55.]: ").strip()
        if inp_ex:
            if inp_ex.lower() in ('none', 'no'):
                exclude_ips = []
            else:
                exclude_ips = [x.strip() for x in inp_ex.split(',') if x.strip()]
        print("-" * 75)

    now = dt.datetime.now()
    since_dt = (now - dt.timedelta(days=args.days)) if args.days > 0 and not date_filter else None
    parsed_df = parse_date_filter(date_filter)

    userdomains_map = load_userdomains_map()
    detected_owner = lookup_domain_owner(target_domain, mapping=userdomains_map) if target_domain else None

    include_archive = not args.no_archive
    log_files = get_log_files(include_archive=include_archive, since_dt=since_dt)
    auth_log_files = get_log_files(
        include_archive=include_archive, since_dt=since_dt,
        patterns=('session_log*', 'login_log*'), include_da=False
    )

    read_errors = []
    # Cargar IPs y sesiones de session_log / login_log para corroborar X-Forwarded-For y actores
    corroborated_ips_by_user = collections.defaultdict(set)
    session_events_by_user = collections.defaultdict(list)
    for auth_path in auth_log_files:
        is_sess_log = 'session_log' in os.path.basename(auth_path)
        for raw_line in open_log_lines(auth_path, errors=read_errors):
            line_s = raw_line.rstrip('\r\n')
            m_dt = re.search(r'^\[([^\]]+)\]\s+\w+\s+\[([^\]]+)\]\s+(.*)$', line_s)
            if not m_dt:
                continue
            ev_dt = parse_cpanel_date(m_dt.group(1))
            if since_dt and ev_dt and ev_dt < since_dt:
                continue
            body = m_dt.group(3)
            tokens = body.split()
            if not tokens:
                continue
            peer = tokens[0]
            ip_info_a = extract_ip_chain(peer, line_s)
            u_match = re.search(r'\b(?:NEW|PURGE|EXPIRED|CREATE)\s+([a-zA-Z0-9._-]+):|\s-\s+([a-zA-Z0-9._@-]+)\s+"', body)
            if not u_match:
                continue
            u_name = (u_match.group(1) or u_match.group(2) or '').lower()
            if not u_name:
                continue
            if is_sess_log or 'FAILED' not in body.upper():
                if ip_info_a['origin_ip'] != 'N/A':
                    corroborated_ips_by_user[u_name].add(ip_info_a['origin_ip'])
                if ip_info_a['connection_ip'] != 'N/A':
                    corroborated_ips_by_user[u_name].add(ip_info_a['connection_ip'])
                m_addr = re.search(r'\baddress=([^\s,]+)', body)
                if m_addr and is_valid_ip(m_addr.group(1)):
                    corroborated_ips_by_user[u_name].add(normalize_ip(m_addr.group(1)))
                session_events_by_user[u_name].append({
                    'epoch': dt_to_epoch(ev_dt) if ev_dt else 0,
                    'date_str': m_dt.group(1),
                    'ip': ip_info_a['origin_ip'],
                    'raw': line_s,
                })

    raw_candidates = []
    seen_event_keys = set()
    files_read = 0

    for log_path in log_files:
        files_read += 1
        bname = os.path.basename(log_path)
        is_dnsadmin = 'dnsadmin_log' in bname
        is_da = 'system.log' in bname

        for raw_line in open_log_lines(log_path, errors=read_errors):
            line_exact = raw_line.rstrip('\r\n')
            line_low_fast = line_exact.lower()
            has_dns_hint = ('zone' in line_low_fast or 'dns' in line_low_fast or
                            'domain' in line_low_fast or 'park' in line_low_fast)
            if not has_dns_hint:
                if not search_term or (search_term.lower() not in line_low_fast and '%' not in line_exact):
                    continue
            if not DNS_KEYWORDS_REGEX.search(line_exact):
                if not search_term:
                    continue
                if search_term.lower() not in line_low_fast and '%' not in line_exact:
                    continue
            decoded_line = url_unquote(line_exact) if '%' in line_exact else line_exact
            decoded_low = decoded_line.lower()

            if not DNS_KEYWORDS_REGEX.search(decoded_line):
                if not (search_term and search_term.lower() in decoded_low):
                    continue

            dnsadmin_parsed = None
            if is_da:
                m_da = DA_SYSTEM_DATE_REGEX.match(line_exact)
                if not m_da:
                    continue
                date_str, body = m_da.groups()
                try:
                    event_dt = dt.datetime.strptime(date_str, '%Y:%m:%d-%H:%M:%S')
                except ValueError:
                    continue
                if since_dt and event_dt < since_dt:
                    continue
                if parsed_df and not event_matches_date_filter(event_dt, parsed_df):
                    continue
                m_u = re.search(r'\buser=([^\s]+)', body)
                log_user = m_u.group(1) if m_u else '(system)'
                m_ip = re.search(r'\bip=([^\s]+)', body)
                ip_info = extract_ip_chain(m_ip.group(1) if m_ip else '', line_exact)
                method, uri, status_code, referer = 'POST', body.split()[0], 200, '-'
                action_label, category = classify_action(body, method)
                outcome = 'CONFIRMED' if category == 'MUTATION' else 'QUERY'
            elif is_dnsadmin:
                m_dt = re.search(r'\[([^\]]+)\]', line_exact)
                date_str = m_dt.group(1) if m_dt else ''
                event_dt = parse_cpanel_date(date_str)
                if since_dt and event_dt and event_dt < since_dt:
                    continue
                if parsed_df and not event_matches_date_filter(event_dt, parsed_df):
                    continue
                dnsadmin_parsed = parse_dnsadmin_line(line_exact)
                if not dnsadmin_parsed:
                    continue
                log_user = 'dnsadmin'
                ip_info = extract_ip_chain('127.0.0.1', line_exact)
                method, uri, referer = 'INTERNAL', dnsadmin_parsed['op'], '-'
                status_code = 200 if dnsadmin_parsed['ok'] else 500
                action_label, category = classify_action(dnsadmin_parsed['op'], 'POST')
                outcome = 'CONFIRMED' if (category == 'MUTATION' and dnsadmin_parsed['ok']) else ('FAILED' if not dnsadmin_parsed['ok'] else 'QUERY')
            else:
                m_clf = CPANEL_LOG_REGEX.match(line_exact)
                if not m_clf:
                    continue
                peer_ip, _, log_user, date_str, method, uri, status_s, _, rest = m_clf.groups()
                status_code = int(status_s)
                event_dt = parse_cpanel_date(date_str)
                if since_dt and event_dt and event_dt < since_dt:
                    continue
                if parsed_df and not event_matches_date_filter(event_dt, parsed_df):
                    continue
                ip_info = extract_ip_chain(peer_ip, line_exact)
                referer = '-'
                m_ref = re.search(r'"(https?://[^"]+)"', rest)
                if m_ref:
                    referer = m_ref.group(1)
                action_label, category = classify_action(uri, method)
                outcome = classify_outcome(status_code, category, 'access_log')

            # Corroborar X-Forwarded-For con session_log/login_log si aplica
            if ip_info['xff_ips'] and ip_info['xff_trusted_proxy']:
                u_low = log_user.lower()
                if u_low in corroborated_ips_by_user and ip_info['origin_ip'] in corroborated_ips_by_user[u_low]:
                    ip_info['xff_verified'] = True

            # Deduplicar líneas solapadas entre archivo activo y archive/
            dedup_key = (date_str, log_user, method, uri if not is_dnsadmin else line_exact, status_code, ip_info['connection_ip'])
            if dedup_key in seen_event_keys:
                continue
            seen_event_keys.add(dedup_key)

            decoded_uri = url_unquote(uri)
            params = extract_parameters(decoded_uri)
            dom = (dnsadmin_parsed['zone'] if dnsadmin_parsed else '') or params.get('domain') or params.get('rootdomain') or ''
            rec_name = params.get('name') or params.get('subdomain') or ''
            rec_type = params.get('type') or ''
            rec_dest = params.get('address') or params.get('cname') or params.get('txtdata') or ''

            fqdn = ''
            if rec_name and dom:
                fqdn = ('%s.%s' % (rec_name, dom)).rstrip('.') if not rec_name.endswith(dom) else rec_name
            elif dom:
                fqdn = dom
            elif rec_name:
                fqdn = rec_name

            raw_candidates.append({
                'dt': event_dt,
                'epoch': dt_to_epoch(event_dt) if event_dt else 0,
                'date_str': date_str,
                'user': log_user,
                'effective_user': log_user,
                'ip_info': ip_info,
                'real_ip': ip_info['origin_ip'],
                'action': action_label,
                'category': category,
                'outcome': outcome,
                'domain': dom,
                'rec_name': rec_name,
                'rec_type': rec_type,
                'rec_dest': rec_dest,
                'fqdn': fqdn,
                'params': params,
                'decoded_uri': decoded_uri,
                'decoded_low': decoded_low,
                'status': status_code,
                'method': method,
                'referer': redact_sensitive(referer),
                'raw': line_exact,
                'source': 'dnsadmin_log' if is_dnsadmin else ('da_system' if is_da else 'access_log'),
                'dnsadmin': dnsadmin_parsed,
                'cluster_replicas': 1,
                'diff': None,
                'has_prior_version': None,
                'correlation': None,
            })

    # 1. Deduplicar replicación DNS Cluster en dnsadmin_log y calcular diff de versiones SAVEZONE
    dnsadmin_events = [e for e in raw_candidates if e['source'] == 'dnsadmin_log']
    other_events = [e for e in raw_candidates if e['source'] != 'dnsadmin_log']
    dnsadmin_events.sort(key=lambda x: (x['epoch'], x['date_str']))

    deduped_dnsadmin = []
    for ev in dnsadmin_events:
        da = ev['dnsadmin']
        merged = False
        if da and da['op'] == 'SAVEZONE' and da['zone']:
            # Buscar réplica idéntica (misma zona y mismo contenido) en ventana <= 5s
            for prev in reversed(deduped_dnsadmin):
                if abs(ev['epoch'] - prev['epoch']) > 5:
                    break
                pda = prev['dnsadmin']
                if pda and pda['op'] == 'SAVEZONE' and pda['zone'] == da['zone'] and pda['zonedata'] == da['zonedata']:
                    prev['cluster_replicas'] += 1
                    merged = True
                    break
        if not merged:
            deduped_dnsadmin.append(ev)

    # Calcular diff entre versiones consecutivas de SAVEZONE por zona
    last_zone_records = {}
    for ev in deduped_dnsadmin:
        da = ev['dnsadmin']
        if da and da['op'] == 'SAVEZONE' and da['zone'] and da['records']:
            z = da['zone']
            if z in last_zone_records:
                ev['has_prior_version'] = True
                ev['diff'] = diff_zone_records(last_zone_records[z], da['records'])
            else:
                ev['has_prior_version'] = False
            last_zone_records[z] = da['records']

    # 2. Correlacionar access_log <-> dnsadmin_log (temporal + dueño en /etc/userdomains)
    access_events = [e for e in other_events if e['source'] == 'access_log']
    for da_ev in deduped_dnsadmin:
        da = da_ev['dnsadmin']
        zone = da['zone'] if da else ''
        zone_owner = lookup_domain_owner(zone, mapping=userdomains_map) if zone else None
        best_acc = None
        best_score = -1
        best_delta = 999
        for acc_ev in access_events:
            delta = abs(acc_ev['epoch'] - da_ev['epoch'])
            if delta > 10:
                continue
            if acc_ev['category'] != 'MUTATION' and da_ev['category'] == 'MUTATION':
                continue
            owner_match = bool(zone_owner and acc_ev['user'].lower() == zone_owner.lower())
            root_match = acc_ev['user'].lower() == 'root'
            if delta <= 2 and (owner_match or root_match):
                score = 3
            elif delta <= 5 and (owner_match or root_match):
                score = 2
            elif delta <= 5:
                score = 1
            else:
                score = 0
            if score > best_score or (score == best_score and delta < best_delta):
                best_score = score
                best_delta = delta
                best_acc = acc_ev

        if best_acc and best_score >= 1:
            conf = 'ALTA' if best_score == 3 else ('MEDIA' if best_score == 2 else 'BAJA')
            corr_info = {
                'confidence': conf,
                'delta_sec': best_delta,
                'effective_user': best_acc['user'],
                'origin_ip': best_acc['real_ip'],
                'zone': zone,
            }
            da_ev['effective_user'] = best_acc['user']
            da_ev['user'] = best_acc['user']
            da_ev['ip_info'] = best_acc['ip_info']
            da_ev['real_ip'] = best_acc['real_ip']
            da_ev['correlation'] = corr_info
            best_acc['correlation'] = corr_info
            if not best_acc['domain'] and zone:
                best_acc['domain'] = zone
                best_acc['fqdn'] = zone
            # Propagar texto decodificado de dnsadmin al access_log correlacionado para filtros post-correlación
            if da and da['zonedata']:
                best_acc['_correlated_zonedata_low'] = da['zonedata'].lower()
                best_acc['_correlated_records'] = da['records']

    all_events = deduped_dnsadmin + other_events

    # 3. Aplicar filtros (usuario, IP, exclusiones, dominio, término de búsqueda) DESPUÉS de correlacionar
    matched_events = []
    ip_counter = collections.Counter()
    user_counter = collections.Counter()
    domain_counter = collections.Counter()
    action_counter = collections.Counter()
    type_counter = collections.Counter()
    outcome_counter = collections.Counter()

    for ev in all_events:
        if target_user:
            u_eff = (ev.get('effective_user') or ev['user']).lower()
            z_owner = (lookup_domain_owner(ev['domain'], mapping=userdomains_map) or '').lower() if ev['domain'] else ''
            if u_eff != target_user and ev['user'].lower() != target_user and z_owner != target_user and target_user not in ev['decoded_low']:
                continue

        ip_info = ev['ip_info']
        actor_ip = ip_info['origin_ip']
        if any(actor_ip.startswith(ex) for ex in exclude_ips):
            continue
        if not ip_info.get('xff_trusted_proxy') and any(ip_info['connection_ip'].startswith(ex) for ex in exclude_ips):
            continue
        if target_ip:
            t_norm = normalize_ip(target_ip)
            if t_norm not in (ip_info['origin_ip'], ip_info['connection_ip']) and t_norm not in ip_info['xff_ips']:
                continue

        corr_zlow = ev.get('_correlated_zonedata_low', '')
        searchable_low = ev['decoded_low'] + ('\n' + corr_zlow if corr_zlow else '')
        if search_term and search_term.lower() not in searchable_low:
            continue

        if target_domain:
            dom_hit = domain_matches_target(target_domain, searchable_low, ev['domain'], ev['rec_name'], ev['fqdn'])
            if not dom_hit and ev.get('dnsadmin') and ev['dnsadmin']['records']:
                for r in ev['dnsadmin']['records']:
                    if domain_matches_target(target_domain, '', ev['domain'], r['name'], r['fqdn']):
                        dom_hit = True
                        break
            if not dom_hit:
                continue

        # Construir detalle legible
        da = ev.get('dnsadmin')
        if da and da['op'] == 'SAVEZONE':
            parts_det = ["Zona: %s" % (da['zone'] or '?')]
            if da['serial']:
                parts_det.append("SOA %s" % da['serial'])
            if ev['cluster_replicas'] > 1:
                parts_det.append("cluster_replicas=%d" % ev['cluster_replicas'])
            if ev['diff']:
                d = ev['diff']
                changes = []
                for r in d['added']:
                    changes.append("+%s (%s %s -> %s)" % (r['fqdn'], r['ttl'], r['rtype'], r['value']))
                for r in d['modified']:
                    changes.append("~%s (%s -> %s)" % (r['fqdn'], r['old_value'], r['value']))
                for r in d['removed']:
                    changes.append("-%s (%s -> %s)" % (r['fqdn'], r['rtype'], r['value']))
                parts_det.append("Cambios vs versión previa: " + (", ".join(changes[:6]) if changes else "sin cambios en registros"))
            elif ev['has_prior_version'] is False:
                # Filtrar registros relevantes si hay target_domain/search_term
                rel_recs = da['records']
                if target_domain or search_term:
                    needle = (search_term or target_domain).lower()
                    filtered_recs = [r for r in da['records'] if needle in r['fqdn'] or needle in r['value'].lower() or needle in r['name']]
                    if filtered_recs:
                        rel_recs = filtered_recs
                rec_strs = ["%s %s IN %s %s" % (r['fqdn'], r['ttl'], r['rtype'], r['value']) for r in rel_recs[:5]]
                parts_det.append("Sin versión anterior en logs (presencia en SAVEZONE, no creación confirmada): " + "; ".join(rec_strs))
            summary_detail = " | ".join(parts_det)
        elif ev['rec_name'] and ev['domain']:
            summary_detail = "%s (%s) -> %s" % (ev['fqdn'], ev['rec_type'] or '?', ev['rec_dest'] or '?')
        elif ev['domain']:
            summary_detail = "Zona: %s" % ev['domain']
        else:
            summary_detail = redact_sensitive(ev['decoded_uri'][:80])

        if ev.get('correlation'):
            c = ev['correlation']
            summary_detail += " [Correlación %s (Δ=%.1fs): usuario=%s, IP=%s]" % (
                c['confidence'], c['delta_sec'], c['effective_user'], c['origin_ip']
            )
        ev['detail'] = summary_detail

        outcome_counter[ev['outcome']] += 1
        ip_counter[actor_ip] += 1
        user_counter[ev['user']] += 1
        if ev['domain']:
            domain_counter[ev['domain']] += 1
        action_counter["[%s] %s" % (ev['outcome'], ev['action'])] += 1

        if ev['outcome'] in ('CONFIRMED', 'REQUEST_2XX'):
            if '_multi_types' in ev['params']:
                for mt in ev['params']['_multi_types']:
                    type_counter[mt] += 1
            elif ev['rec_type']:
                type_counter[ev['rec_type'].upper()] += 1
            elif ev.get('diff'):
                for r in ev['diff']['added'] + ev['diff']['modified'] + ev['diff']['removed']:
                    type_counter[r['rtype']] += 1
            elif da and da['records'] and (target_domain or search_term):
                needle = (search_term or target_domain).lower()
                for r in da['records']:
                    if needle in r['fqdn'] or needle in r['value'].lower() or needle in r['name']:
                        type_counter[r['rtype']] += 1

        matched_events.append(ev)

    # Orden cronológico estricto antes de aplicar --limit
    matched_events.sort(key=lambda x: (x['epoch'], x['date_str']))

    # Zona física en disco
    domains_to_check = set()
    if target_domain:
        domains_to_check.add(target_domain)
    for d, _ in domain_counter.most_common(3):
        domains_to_check.add(d)

    physical_zones = {}
    seen_zone_paths = set()
    for dom in domains_to_check:
        p_info = inspect_physical_zone_file(dom, target_search=search_term)
        if p_info['file_exists'] and p_info['path']:
            rp = os.path.realpath(p_info['path'])
            if rp in seen_zone_paths:
                continue
            seen_zone_paths.add(rp)
            physical_zones[dom] = p_info

    # .lastlogin
    users_to_check_lastlogin = set()
    if target_user:
        users_to_check_lastlogin.add(target_user)
    elif detected_owner:
        users_to_check_lastlogin.add(detected_owner)
    if not users_to_check_lastlogin:
        for u, _ in user_counter.most_common(5):
            if u not in ('dnsadmin', 'root', '(system)'):
                users_to_check_lastlogin.add(u)

    lastlogin_records = []
    if (args.check_lastlogin or len(matched_events) == 0 or bool(date_filter)) and users_to_check_lastlogin:
        for u in users_to_check_lastlogin:
            lastlogin_records.extend(
                check_user_lastlogin(u, parsed_df=parsed_df, since_dt=since_dt, target_ip=target_ip, exclude_ips=exclude_ips)
            )

    confirmed_mutations = [e for e in matched_events if e['outcome'] in ('CONFIRMED', 'REQUEST_2XX')]
    queries_redirects_failed = [e for e in matched_events if e['outcome'] in ('QUERY', 'REDIRECT', 'FAILED', 'OTHER')]

    # ==============================================================================
    # REPORTE ESTANDARIZADO PARA IRIS SOC ABUSE SYNC
    # ==============================================================================
    out = []
    out.append("=" * 80)
    out.append("FUENTE / HERRAMIENTA: 10. DNS & Subdomain Changes Investigator (%s)" % detect_server_type().upper())
    out.append("TÍTULO / RESUMEN: Auditoría de cambios DNS, subdominios y alias (%s)" % (target_domain or target_user or 'General'))
    out.append("=" * 80)
    out.append("Generado el: %s | Archivos leídos: %d (archive=%s)" % (now.strftime('%Y-%m-%d %H:%M:%S'), files_read, include_archive))
    if detected_owner:
        out.append("Dueño detectado en /etc/userdomains: %s" % detected_owner)
    if read_errors:
        out.append("Advertencias/Errores de lectura (%d): %s" % (len(read_errors), "; ".join(read_errors[:5])))

    out.append("\nHALLAZGOS PRINCIPALES:")
    out.append("  Confirmadas (dnsadmin/DA) / Solicitudes 2xx: %d (%d confirmadas, %d 2xx)" % (
        outcome_counter['CONFIRMED'] + outcome_counter['REQUEST_2XX'],
        outcome_counter['CONFIRMED'],
        outcome_counter['REQUEST_2XX']
    ))
    out.append("  Consultas de solo lectura (QUERY):           %d" % outcome_counter['QUERY'])
    out.append("  Redirecciones (3xx):                         %d" % outcome_counter['REDIRECT'])
    out.append("  Solicitudes fallidas/denegadas (4xx/5xx):    %d" % outcome_counter['FAILED'])
    out.append("  IPs operadoras únicas:                       %d" % len(ip_counter))
    out.append("  Tipos de registro modificados (2xx/conf):    %s" % (
        ", ".join("%s (%d)" % (k, v) for k, v in type_counter.items()) or 'N/A'
    ))

    out.append("\n" + "=" * 80)
    out.append("DETALLES FORENSES Y TIMELINE CRONOLÓGICO (ORDENADO POR TIMESTAMP)")
    out.append("=" * 80)
    if matched_events:
        for ev in matched_events[:args.limit]:
            ip_info = ev['ip_info']
            geo = query_ip_info(ev['real_ip'], allow_geo=(not args.no_geo))
            geo_desc = "%s - %s" % (geo.get('countryCode', '??'), geo.get('isp', 'N/A')) if geo else 'Geo N/A'
            if ip_info['xff_ips']:
                if ip_info.get('xff_verified'):
                    xff_label = 'corroborado por session/login_log'
                elif ip_info.get('xff_trusted_proxy'):
                    xff_label = 'reportado vía proxy local (no corroborado)'
                else:
                    xff_label = 'no verificado (peer externo)'
                xff_note = "peer=%s, XFF=%s" % (ip_info['connection_ip'], xff_label)
            else:
                xff_note = 'conexión directa'
            local_ts = ev['dt'].strftime('%Y-%m-%d %H:%M:%S') if ev['dt'] else ''
            out.append("  %s | [%s] %s | %s | HTTP %s (%s)" % (
                ev['date_str'], ev['outcome'], ev['action'], ev['user'], ev['status'], ev['method']
            ))
            ts_note = " | Hora local: %s" % local_ts if local_ts and local_ts not in ev['date_str'] else ""
            out.append("    IP: %s (%s) [%s]%s" % (ev['real_ip'], xff_note, geo_desc, ts_note))
            if ev['detail']:
                out.append("    Detalle: %s" % ev['detail'])
    else:
        if read_errors:
            out.append("  Sin eventos coincidentes; sin embargo hubo %d error(es) de lectura (ver cabecera)." % len(read_errors))
        else:
            out.append("  Sin eventos DNS/subdominios en los logs para los filtros aplicados.")

    # Notas independientes para IRIS SOC Abuse Sync
    out.append("\n" + "=" * 80)
    out.append("NOTAS INDEPENDIENTES PARA BITÁCORA IRIS SOC ABUSE SYNC (LOGS CRUDOS EXACTOS)")
    out.append("=" * 80)

    out.append("\n--- [NOTA IRIS 1] Fuente: Panel Access / DNSAdmin (Modificaciones 2xx y Confirmadas) ---")
    out.append("Título / Resumen: Operaciones de modificación DNS/Subdominios (%d eventos)" % len(confirmed_mutations))
    out.append("Hallazgos: Confirmadas=%d | Solicitudes 2xx=%d" % (outcome_counter['CONFIRMED'], outcome_counter['REQUEST_2XX']))
    out.append("Evidencia cruda:")
    if confirmed_mutations:
        for ev in confirmed_mutations[:args.limit]:
            out.append(redact_sensitive(ev['raw']))
    else:
        out.append("(Sin modificaciones DNS confirmadas o 2xx)")

    out.append("\n--- [NOTA IRIS 2] Fuente: Panel Access / DNSAdmin (Consultas, Redirecciones 3xx y Fallos 4xx/5xx) ---")
    out.append("Título / Resumen: Consultas de zona y solicitudes no confirmadas (%d eventos)" % len(queries_redirects_failed))
    out.append("Hallazgos: Consultas=%d | Redirecciones 3xx=%d | Fallos 4xx/5xx=%d" % (
        outcome_counter['QUERY'], outcome_counter['REDIRECT'], outcome_counter['FAILED']
    ))
    out.append("Evidencia cruda:")
    if queries_redirects_failed:
        for ev in queries_redirects_failed[:args.limit]:
            out.append(redact_sensitive(ev['raw']))
    else:
        out.append("(Sin consultas, redirecciones ni fallos)")

    out.append("\n--- [NOTA IRIS 3] Fuente: Zonas Físicas (/var/named/*.db) ---")
    out.append("Título / Resumen: Estado actual en disco de zonas DNS (%d zonas)" % len(physical_zones))
    out.append("Hallazgos: %s" % (", ".join("%s (SOA %s)" % (d, p.get('serial') or 'N/A') for d, p in physical_zones.items()) or 'Sin zonas inspeccionadas'))
    out.append("Evidencia cruda:")
    if physical_zones:
        for dom, p_info in physical_zones.items():
            out.append("; Zona %s (%s) mtime=%s serial=%s" % (
                dom, p_info['path'], p_info['mtime'].strftime('%Y-%m-%d %H:%M:%S') if p_info['mtime'] else 'N/A', p_info.get('serial') or 'N/A'
            ))
            for r in p_info.get('records', [])[:10]:
                out.append(r)
    else:
        out.append("(Sin archivos de zona física coincidentes)")

    out.append("\n--- [NOTA IRIS 4] Fuente: Historial de Accesos (/home/*/.lastlogin) ---")
    out.append("Título / Resumen: Accesos persistentes a cuenta (%d registros)" % len(lastlogin_records))
    out.append("Hallazgos: Usuarios consultados=%s" % (", ".join(sorted(users_to_check_lastlogin)) or 'N/A'))
    out.append("Evidencia cruda:")
    if lastlogin_records:
        for ll in lastlogin_records[:30]:
            out.append(ll['raw'])
    else:
        out.append("(Sin registros de .lastlogin para los filtros indicados)")

    out.append("\n" + "=" * 80)
    out.append("FIN DEL REPORTE")
    out.append("=" * 80)

    result_text = "\n".join(out) + "\n"

    if args.output:
        try:
            with io.open(args.output, 'w', encoding='utf-8') as fh:
                fh.write(result_text)
            print("[+] Reporte forense guardado en: %s" % args.output)
        except (OSError, IOError) as e:
            print("[!] Error al guardar archivo: %s" % e, file=sys.stderr)
            print(result_text.encode('utf-8') if sys.version_info[0] == 2 else result_text)
    else:
        print(result_text.encode('utf-8') if sys.version_info[0] == 2 else result_text)


if __name__ == '__main__':
    main()
