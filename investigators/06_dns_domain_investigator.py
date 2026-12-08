#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
06. DNS & Domain Investigator
Plataformas: Multiplataforma (Linux, Windows Server, macOS)
Uso:
  python3 06_dns_domain_investigator.py
  python3 06_dns_domain_investigator.py --domain misitio.com
  python3 06_dns_domain_investigator.py --domain misitio.com --check-local-ip
  python3 06_dns_domain_investigator.py --domain misitio.com --resolvers 8.8.8.8,1.1.1.1

Resuelve registros A, AAAA, NS, MX, TXT (SPF/DMARC) y SOA.
Identifica IP de hosting, proveedor ASN/CDN (Cloudflare, etc.),
compara si el dominio apunta al servidor actual o es externo,
y analiza discrepancias de propagación entre resolvers.
Incluye sección de evidencia con líneas de resolución DNS crudas para Iris.
"""

from __future__ import print_function, absolute_import, division, unicode_literals

import argparse
import bz2
import contextlib
import glob
import gzip
import os
import zlib
import datetime as dt
import io
import itertools
import locale
import tempfile
import time
import json
import platform
import re
import socket
import subprocess
import sys
from contextlib import closing

try:
    import lzma
    if not hasattr(lzma, 'open'):
        lzma = None
except ImportError:
    lzma = None

try:
    from urllib.request import Request, urlopen
except ImportError:
    from urllib2 import Request, urlopen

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


def get_local_server_ips():
    ips = set()
    try:
        ips.update(item[4][0].split('%', 1)[0]
                   for item in socket.getaddrinfo(socket.gethostname(), None))
    except socket.error:
        pass
    commands = ([['ipconfig']] if platform.system() == 'Windows'
                else [['ip', 'addr'], ['ifconfig']])
    for command in commands:
        code, stdout, _ = run_command(command, timeout=3)
        if code:
            continue
        for line in stdout.splitlines():
            match = re.match(r'\s*inet6?\s+(?:addr:\s*)?([^\s/]+)', line)
            if not match and command[0] == 'ipconfig':
                match = re.search(r'\bIPv[46]\b[^:]*:\s*(\S+)', line, re.I)
            if match:
                ips.add(match.group(1).split('%', 1)[0].split('(', 1)[0])
        break
    return {ip for ip in ips if ip_key(ip)}


def execute_dns_query(domain, qtype, server=None):
    """Devuelve el comando y sus tres resultados, incluidos los diagnósticos."""
    dig = ['dig', '+time=3', '+tries=1', '+noall', '+comments', '+answer']
    if server:
        dig.append('@' + server)
    dig.extend(['-q', domain, '-t', qtype])
    result = run_command(dig)
    if result[0] != -1:
        return dig, result
    nslookup = ['nslookup', '-type=' + qtype, domain]
    if server:
        nslookup.append(server)
    return nslookup, run_command(nslookup)


def answer_ips(output, tool, qtype):
    family = 4 if qtype == 'A' else 6
    found = {}
    in_answer = False
    address_block = False
    for line in output.splitlines():
        if tool == 'dig':
            fields = line.split()
            values = (fields[4:5] if len(fields) == 5 and fields[1].isdigit()
                      and fields[2:4] == ['IN', qtype] else [])
        else:
            # El encabezado Server/Address precede al bloque Name/Addresses.
            if re.match(r'^\s*(?:name|nombre|nom|nome)\s*:', line, re.I):
                in_answer = True
            match = re.match(u'^\\s*(?:address(?:es)?|direcci[oó]n(?:es)?|adresses?|'
                             u'endere[cç]os?)\\s*:\\s*(.*)$', line, re.I)
            record = re.match(r'^\s*\S+\s+has\s+(?:IPv6\s+)?address\s+(\S+)\s*$', line, re.I)
            if record:
                values = [record.group(1)]
                address_block = False
            elif in_answer and match:
                values = match.group(1).split()
                address_block = True
            elif address_block and line[:1].isspace() and line.strip():
                values = line.split()
                address_block = all(ip_key(value) for value in values)
                if not address_block:
                    values = []
            else:
                values = []
                address_block = False
        for value in values:
            key = ip_key(value)
            if key and key[0] == family:
                found.setdefault(key, value)
    return sorted(found.values())


def answer_records(output, tool, qtype):
    """Extrae registros NS, MX, TXT, SOA de dig o nslookup."""
    records = []
    if tool == 'dig':
        for line in output.splitlines():
            s = line.strip()
            if not s or s.startswith(';'):
                continue
            parts = s.split(None, 4)
            if len(parts) == 5 and parts[1].isdigit() and parts[2] == 'IN' and parts[3].upper() == qtype:
                val = parts[4].strip()
                if val and val not in records:
                    records.append(val)
    else:
        for line in output.splitlines():
            s = line.strip()
            if qtype == 'NS':
                m = re.search(r'nameserver\s*=\s*(\S+)', s, re.I)
                if m and m.group(1) not in records:
                    records.append(m.group(1))
            elif qtype == 'MX':
                m = re.search(r'mail exchanger\s*=\s*(.+)$', s, re.I)
                if m and m.group(1).strip() not in records:
                    records.append(m.group(1).strip())
            elif qtype == 'TXT':
                m = re.search(r'text\s*=\s*(.+)$', s, re.I)
                if m and m.group(1).strip() not in records:
                    records.append(m.group(1).strip())
            elif qtype == 'SOA':
                m = re.search(r'(?:origin|primary name server)\s*=\s*(\S+)', s, re.I)
                if m and m.group(1) not in records:
                    records.append(m.group(1))
    return records


def cdn_hint(address):
    key = ip_key(address)
    if not key or key[0] != 4:
        return None
    a, b, c, _ = key[1]
    # Rangos exactos de Cloudflare: 104.16.0.0/13 (16-23), 104.24.0.0/14 (24-27),
    # 172.64.0.0/13 (64-71), 162.158.0.0/15 (158-159)
    if ((a == 104 and (16 <= b <= 23 or 24 <= b <= 27))
            or (a == 172 and 64 <= b <= 71)
            or (a == 162 and 158 <= b <= 159)):
        return 'Cloudflare'
    if (a, b) == (151, 101):
        return 'Fastly'
    if (a, b, c) in ((192, 88, 134), (192, 88, 135)) or (
            (a, b) == (185, 93) and 228 <= c <= 231):
        return 'Sucuri'
    return None


def query_ip_info(ip_addr):
    if not ip_key(ip_addr):
        return {}
    if re.match(r'^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|'
                r'::1$|f[cd]|fe[89ab])', ip_addr, re.I):
        return {'isp': 'IP privada o local'}
    try:
        url = "http://ip-api.com/json/%s?fields=status,country,isp,org,as,query" % ip_addr
        req = Request(url, headers={'User-Agent': 'Neubox-Abuse-Investigator/1.0'})
        with closing(urlopen(req, timeout=4)) as response:
            data = json.loads(response.read().decode('utf-8'))
            return data if data.get('status') == 'success' else {}
    except (IOError, OSError, ValueError):
        return {}



def append_log_evidence(paths, findings, evidence, limit, domain=None):
    if not paths or limit == 0:
        return
    errors = []
    target_needle = domain.rstrip('.').lower() if domain else None
    for path in log_paths([item.strip() for item in paths.split(',') if item.strip()],
                          errors, include_rotations=True):
        evidence.extend(['', 'Log | %s' % path])
        matched_count = 0
        try:
            with open_log(path) as stream:
                for line in stream:
                    raw = line.rstrip('\r\n')
                    if target_needle and target_needle not in raw.lower():
                        continue
                    evidence.append(raw)
                    matched_count += 1
                    forwarded = forwarded_header(raw)
                    if forwarded:
                        first = raw.split(None, 1)
                        addresses = address_fields(first[0] if first else None, forwarded)
                        if addresses['origin_ip']:
                            findings.append('%s | XFF declarado | %s' %
                                            (path, address_summary(addresses)))
                    if matched_count >= limit:
                        break
        except (IOError, OSError, EOFError, ValueError, zlib.error,
                lzma.LZMAError if lzma is not None else IOError) as exc:
            errors.append('%s: %s' % (path, as_text(str(exc))))
        if target_needle and matched_count == 0:
            evidence.append('(sin coincidencias para %s)' % target_needle)
    evidence.extend('Lectura: %s' % error for error in errors)


def main():
    epilog = (
        "Ejemplos de ejecución directa en terminal (One-liner):\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/06_dns_domain_investigator.py) --domain misitio.com\n"
        "  python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/06_dns_domain_investigator.py) --domain misitio.com --resolvers 8.8.8.8,1.1.1.1\n"
    )
    parser = argparse.ArgumentParser(
        description='06. DNS & Domain Investigator — Resolución Forense, MX, SPF, Hosting y Evidencia IRIS',
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--domain', help='Nombre de dominio a auditar (ej. empresa.com)')
    parser.add_argument('--resolvers', default='8.8.8.8,1.1.1.1', help='Lista de resolvers DNS separados por coma')
    parser.add_argument('--check-local-ip', action='store_true', help='Comparar A y AAAA con las interfaces locales')
    parser.add_argument('--log-files', help='Logs complementarios separados por coma')
    parser.add_argument('--max-log-lines', type=int, default=15, help='Máximo por log complementario')
    parser.add_argument('--no-geo', action='store_true', help='Desactivar consultas externas de ASN/GeoIP')
    parser.add_argument('--output', help='Ruta para guardar el reporte')
    parser.add_argument('--interactive', action='store_true', help='Modo interactivo')

    if len(sys.argv) == 1 and sys.stdin.isatty():
        print("=" * 70)
        print("  06. DNS & Domain Investigator — Asistente de Inicio")
        print("=" * 70)
        print("Selecciona cómo deseas ejecutar:")
        print("  1) Asistente interactivo guiado (Ingresar dominio) [Recomendado]")
        print("  2) Ver ayuda completa y opciones de comando (--help)")
        opt = prompt("Opción [1-2, def: 1]: ").strip()
        if opt == '2':
            parser.print_help()
            sys.exit(0)
        else:
            sys.argv.append('--interactive')

    args = parser.parse_args()
    if args.max_log_lines < 0:
        parser.error('El límite de líneas debe ser no negativo')

    domain = args.domain
    if not domain:
        if sys.stdin.isatty():
            domain = prompt("Ingresa el dominio a investigar (ej. cliente.com): ").strip()
        else:
            print("[!] Debes especificar --domain", file=sys.stderr)
            sys.exit(1)

    try:
        domain = as_text(domain).lower().strip().rstrip('/').encode('idna').decode('ascii')
    except UnicodeError:
        parser.error('Dominio inválido')
    if not re.match(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?\Z', domain):
        parser.error('Dominio inválido')
    resolvers = [item.strip() for item in args.resolvers.split(',') if item.strip()]
    if any(not ip_key(item) for item in resolvers):
        parser.error('Los resolvers deben ser direcciones IP')
    primary = resolvers[0] if resolvers else None
    evidence, findings = [], []
    answers = {}

    def collect(name, qtype, server):
        command, (code, stdout, stderr) = execute_dns_query(name, qtype, server)
        tool = command[0]
        combined_out = (stdout or '') + '\n' + (stderr or '')
        status = re.search(r'\bstatus:\s*([A-Z]+)', stdout) if tool == 'dig' else None
        dns_status = status.group(1) if status else None
        if tool == 'nslookup' and re.search(r'\b(?:NXDOMAIN|non-existent domain)\b',
                                             combined_out, re.I):
            dns_status = 'NXDOMAIN'
        diagnostic_error = re.search(r'(?i)\b(?:SERVFAIL|REFUSED|FORMERR|NOTIMP|'
                                     r'timed?\s*out|no servers could be reached|'
                                     r'communications error|connection refused)\b',
                                     combined_out if tool == 'nslookup' else stderr)
        if diagnostic_error and not dns_status:
            err_tok = diagnostic_error.group(0).upper()
            if err_tok in ('SERVFAIL', 'REFUSED', 'FORMERR', 'NOTIMP'):
                dns_status = err_tok
            elif 'TIMED' in err_tok or 'TIMEOUT' in err_tok:
                dns_status = 'TIMEOUT'
        success = (code == 0 and dns_status in (None, 'NOERROR', 'NXDOMAIN')
                   and not diagnostic_error)
        evidence.extend(['', '%s | %s | %s | %s' % (tool, name, qtype, server or 'resolver del sistema'),
                         u'Código de salida: %s | Estado DNS: %s' % (code, dns_status or '-'),
                         'stdout'])
        evidence.extend(stdout.splitlines())
        if stderr:
            evidence.append('stderr')
            evidence.extend(stderr.splitlines())
        if not success:
            findings.append(u'%s %s vía %s: consulta fallida (código %s, estado %s)' %
                            (name, qtype, server or 'sistema', code, dns_status or '-'))
            return None
        if dns_status == 'NXDOMAIN':
            findings.append(u'%s %s vía %s: NXDOMAIN (dominio inexistente)' %
                            (name, qtype, server or 'sistema'))
            return []
        if qtype in ('A', 'AAAA'):
            ips = answer_ips(stdout, tool, qtype)
            if not ips and dns_status == 'NOERROR':
                findings.append(u'%s %s vía %s: NODATA (sin registros %s)' %
                                (name, qtype, server or 'sistema', qtype))
            return ips
        return answer_records(stdout, tool, qtype)

    for qtype in ('A', 'AAAA', 'NS', 'MX', 'TXT', 'SOA'):
        answers[qtype] = collect(domain, qtype, primary)
    dmarc_records = collect('_dmarc.' + domain.rstrip('.'), 'TXT', primary)
    hosting = []
    for qtype in ('A', 'AAAA'):
        values = answers[qtype]
        findings.append('%s: %s' % (qtype, ', '.join(values or []) or
                                   ('sin respuesta válida' if values is None else 'sin direcciones')))
        hosting.extend(values or [])
        for resolver in resolvers[1:]:
            alternative = collect(domain, qtype, resolver)
            if (values is not None and alternative is not None and
                    {ip_key(ip) for ip in values} != {ip_key(ip) for ip in alternative}):
                findings.append('%s difiere vía %s: %s' %
                                (qtype, resolver, ', '.join(alternative) or 'sin direcciones'))

    for qtype in ('NS', 'MX', 'SOA'):
        vals = answers.get(qtype)
        if vals:
            findings.append('%s: %s' % (qtype, '; '.join(vals[:6])))
        elif vals is not None:
            findings.append('%s: sin registros (NODATA/NXDOMAIN)' % qtype)

    txt_vals = answers.get('TXT') or []
    spf_vals = [t for t in txt_vals if 'v=spf1' in t.lower()]
    findings.append('SPF: %s' % ('; '.join(spf_vals) if spf_vals else 'no encontrado'))
    dmarc_vals = [t for t in (dmarc_records or []) if 'v=dmarc1' in t.lower()]
    findings.append('DMARC: %s' % ('; '.join(dmarc_vals) if dmarc_vals else 'no encontrado'))

    # Comparar resolver primario contra servidores autoritativos (NS)
    ns_hosts = [ns.rstrip('.') for ns in (answers.get('NS') or [])[:2]]
    for ns_host in ns_hosts:
        for qtype in ('A', 'AAAA'):
            auth_vals = collect(domain, qtype, ns_host)
            prim_vals = answers.get(qtype)
            if (prim_vals is not None and auth_vals is not None and
                    {ip_key(ip) for ip in prim_vals} != {ip_key(ip) for ip in auth_vals}):
                findings.append('%s difiere entre resolver (%s) y autoritativo (%s): %s' % (
                    qtype, primary or 'sistema', ns_host, ', '.join(auth_vals) or 'sin direcciones'
                ))

    if args.check_local_ip:
        local = get_local_server_ips()
        matched = sorted(ip for ip in hosting if ip_key(ip) in {ip_key(item) for item in local})
        findings.append('Coincidencias locales: %s' % (', '.join(matched) or
                        ('ninguna' if local and hosting else 'datos insuficientes')))
    hints = sorted({cdn_hint(ip) for ip in hosting} - {None})
    if hints:
        findings.append('Coincidencia orientativa con rangos CDN: %s' % ', '.join(hints))
    if hosting and not args.no_geo:
        info = query_ip_info(hosting[0])
        if info:
            findings.append('Proveedor/ASN para %s: %s | %s | %s' %
                            (hosting[0], info.get('isp', '-'), info.get('as', '-'),
                             info.get('country', '-')))
    append_log_evidence(args.log_files, findings, evidence, args.max_log_lines, domain=domain)
    emit(report('06. DNS & Domain Investigator', '%s | %s UTC' %
                (domain, utc_now()), findings, evidence), args.output)


if __name__ == '__main__':
    main()
