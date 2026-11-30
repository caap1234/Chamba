#!/usr/bin/env python3
"""Auditoría local y de solo lectura de enlaces (phishing/malware) en correos procesados por Exim (cPanel y DirectAdmin).

Extrae dominios y URLs de phishing cruzando /var/log/exim_mainlog con buzones Maildir.
Por defecto opera 100% en memoria con salida formateada directa en terminal.

Ejecución directa One-Liner en terminal:
  python3 <(wget -qO- "https://raw.githubusercontent.com/caap1234/Chamba/main/secops/exim_phishing_links.py?$(date +%s)")
  o
  python3 <(curl -sL "https://caap1234.github.io/tools/scripts/exim_phishing_links.py?$(date +%s)")
"""
import argparse
import csv
import datetime as dt
import glob
import gzip
import html
import os
import re
import shutil
import socket
import subprocess
import sys
from collections import Counter
from email import policy
from email.header import decode_header, make_header
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_SUBJECT_RE = (
    r'(Aviso de expiraci(?:\\363|ó|=F3|=C3=B3|o)n|'
    r'expiraci[óo\\363]n de dominios|'
    r'renovaci[óo\\363]n.*dominio|'
    r'suspensi[óo\\363]n.*dominio|'
    r'(?:tu\s+)?sitio\s*web.*sin\s*conexi[oó\\363]n|'
    r'sitio\s*web.*fuera\s*de\s*servicio|'
    r'(?:plan\s+de\s+)?hosting.*venci[oó\\363]|'
    r'venci[oó\\363]\s*hoy|'
    r'restaurar\s+tu\s+sitio|'
    r'conexi[oó\\363]n\s+al\s+dominio|'
    r'renovar\s+plan|'
    r'\bNeubox\b)'
)
ENTRY_RE = re.compile(r'^\S+\s+\S+\s+(?:\[\d+\]\s+)?([A-Za-z0-9]{5,}-[A-Za-z0-9]+-[A-Za-z0-9]+|\S+)\s+<=\s+(\S+)\s+(.*)$')
STATUS_RE = re.compile(r'^\S+\s+\S+\s+(?:\[\d+\]\s+)?([A-Za-z0-9]{5,}-[A-Za-z0-9]+-[A-Za-z0-9]+)\s+(=>|->|\*\*|==)\s+(.*)$')
EXIM_RE = re.compile(r'\b([0-9][A-Za-z0-9]{5}-[0-9A-Za-z]{6,11}-[0-9A-Za-z]{2,5})\b')
IP_RE = re.compile(r'\[(\d{1,3}(?:\.\d{1,3}){3})\]')
URL_RE = re.compile(r'https?://[^\s<>"\']+', re.I)
ACTION_RE = re.compile(
    r'renov|pagar|pago|payment|pay now|factura|actualizar|continuar|verificar|'
    r'renew|expire|reactiv|soporte|acceso|login|iniciar|cuenta|desbloque|'
    r'restaurar|re-activar|desactivar|servicio|conectar|conexi[oó]n|plan',
    re.I
)
PRIVATE_IP_PREFIXES = (
    '127.', '10.', '192.168.', '172.16.', '172.17.', '172.18.', '172.19.',
    '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
    '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.', '0.',
    '::1', 'fe80:'
)
CSV_FIELDS = [
    'server', 'exim_id', 'sender', 'sender_from', 'recipient', 'subject',
    'source_ip', 'gateway_ip', 'url', 'url_host', 'anchor_text', 'action_link',
    'is_image', 'mail_file'
]


def is_public_ip(ip):
    """Comprueba si una dirección IP es pública."""
    return bool(ip) and not ip.startswith(PRIVATE_IP_PREFIXES)


def decode_subject(val):
    """Decodifica asuntos de Exim manejando escapes octales (\363, \303\241) y encabezados MIME RFC 2047."""
    if not val:
        return ''
    try:
        def replace_octals(m):
            chunk = m.group(0)
            octals = re.findall(r'\\([0-7]{3})', chunk)
            b = bytes([int(o, 8) for o in octals])
            try:
                return b.decode('utf-8')
            except UnicodeDecodeError:
                return b.decode('latin1', errors='replace')
        val = re.sub(r'(?:\\[0-7]{3})+', replace_octals, val)
    except Exception:
        pass
    try:
        val = str(make_header(decode_header(val)))
    except Exception:
        pass
    return re.sub(r'\s+', ' ', val).strip()


class Anchors(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.active = []
        self.found = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == 'a':
            href = dict(attrs).get('href', '')
            self.active.append([href, ''])

    def handle_data(self, data):
        if self.active:
            self.active[-1][1] += data

    def handle_endtag(self, tag):
        if tag.lower() == 'a' and self.active:
            self.found.append(tuple(self.active.pop()))


def clean_url(raw_url):
    """Limpia y valida un enlace extraído."""
    if not raw_url:
        return ''
    u = html.unescape(raw_url).strip('\'" \t\r\n').rstrip('.,;)>]')
    if u.lower().startswith(('http://', 'https://')):
        return u
    return ''


def links_from_message(raw):
    """Extrae enlaces y texto de anclaje de un correo electrónico en bytes (soporta Base64/Quoted-Printable)."""
    message = BytesParser(policy=policy.default).parsebytes(raw)
    found = set()

    for part in message.walk():
        ctype = part.get_content_type()
        if ctype not in ('text/html', 'text/plain'):
            continue

        try:
            text = part.get_content()
            if not isinstance(text, str):
                text = str(text)
        except Exception:
            try:
                payload = part.get_payload(decode=True) or b''
                text = payload.decode('utf-8', errors='replace')
            except Exception:
                continue

        if not text:
            continue

        if ctype == 'text/html' or '<a ' in text.lower():
            parser = Anchors()
            try:
                parser.feed(text)
                for url, label in parser.found:
                    u = clean_url(url)
                    if u:
                        anchor_text = ' '.join(label.split())[:180]
                        found.add((u, anchor_text or '(enlace web)'))
            except Exception:
                pass

            known_urls = {u for u, _ in found}
            for url in URL_RE.findall(text):
                u = clean_url(url)
                if u and u not in known_urls:
                    found.add((u, 'texto plano'))
        else:
            for url in URL_RE.findall(text):
                u = clean_url(url)
                if u:
                    found.add((u, 'texto plano'))

    return message, sorted(found)


def extract_ips_from_message(message, log_ip=None):
    """Extrae la IP origen real y la IP de conexión/gateway desde encabezados SPF, Auth y Received."""
    spf_ip = None
    for spf in message.get_all('Received-SPF', []) or []:
        m = re.search(r'client-ip=([0-9a-fA-F.:]+)', str(spf))
        if m and is_public_ip(m.group(1)):
            spf_ip = m.group(1)
            break

    auth_ip = None
    for auth in message.get_all('Authentication-Results', []) or []:
        m = re.search(r'smtp\.(?:remote-ip|client-ip)=([0-9a-fA-F.:]+)', str(auth))
        if m and is_public_ip(m.group(1)):
            auth_ip = m.group(1)
            break

    header_ip = None
    for h in ('X-Originating-IP', 'X-Sender-IP', 'X-Real-IP', 'X-Client-IP', 'X-Forwarded-For'):
        val = message.get(h)
        if val:
            m = re.search(r'(\d{1,3}(?:\.\d{1,3}){3})', str(val))
            if m and is_public_ip(m.group(1)):
                header_ip = m.group(1)
                break

    received_ips = []
    # Recorrer Received en orden cronológico inverso (desde el primer salto externo hasta el último)
    for r in reversed(message.get_all('Received', []) or []):
        for ip in IP_RE.findall(str(r)):
            if is_public_ip(ip) and ip not in received_ips:
                received_ips.append(ip)

    real_ip = spf_ip or auth_ip or header_ip
    if not real_ip and received_ips:
        real_ip = received_ips[0]
    if not real_ip:
        real_ip = log_ip or ''

    gateway_ip = ''
    if log_ip and log_ip != real_ip:
        gateway_ip = log_ip
    elif received_ips and received_ips[-1] != real_ip:
        gateway_ip = received_ips[-1]

    return real_ip, gateway_ip


def extract_ip_from_message(message):
    """Compatibilidad: extrae la IP pública origen desde los encabezados."""
    real_ip, _ = extract_ips_from_message(message)
    return real_ip


def read_log(fp):
    """Lee un archivo de log soportando compresión gzip."""
    op = gzip.open if fp.endswith('.gz') else open
    try:
        with op(fp, 'rt', encoding='utf-8', errors='replace') as f:
            yield from f
    except (OSError, EOFError):
        pass


def load_userdomains():
    """Carga mapeo dominio -> usuario cPanel desde /etc/userdomains."""
    ud = {}
    if os.path.exists('/etc/userdomains'):
        try:
            with open('/etc/userdomains', 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and ':' in line and not line.startswith('#'):
                        dom, user = line.split(':', 1)
                        ud[dom.strip().lower()] = user.strip()
        except OSError:
            pass
    return ud


def load_userhomes():
    """Carga mapeo usuario -> directorio home desde /etc/passwd."""
    homes = {}
    if os.path.exists('/etc/passwd'):
        try:
            with open('/etc/passwd', 'r') as f:
                for line in f:
                    parts = line.strip().split(':')
                    if len(parts) >= 6:
                        homes[parts[0]] = parts[5]
        except OSError:
            pass
    return homes


def parse_recipient(rcpt):
    """Extrae usuario local, dominio y subcarpeta (soporta 'user@dom.com', '<user@dom.com>', 'Nombre <user@dom.com>')."""
    if not rcpt:
        return '', '', ''
    m = re.search(r'<([^>]+)>', rcpt)
    clean = m.group(1).strip() if m else rcpt.strip()
    if '@' not in clean:
        for token in rcpt.replace('<', ' ').replace('>', ' ').split():
            if '@' in token:
                clean = token.strip(',;')
                break
    if '@' not in clean:
        return '', '', ''
    local_part, domain = clean.rsplit('@', 1)
    folder = ''
    if '+' in local_part:
        local_part, folder = local_part.split('+', 1)
    return local_part.strip().lower(), domain.strip().lower(), folder.strip().lower()


def select_ids(logs, allowed_senders, subject_pattern, cutoff_str=None, verbose=False, allowed_sender_patterns=None):
    """Escanea los logs de Exim y selecciona los IDs que coinciden con los filtros, analizando estados de entrega."""
    raw_messages = {}
    source_ips = {}
    delivery_status = {}
    delivery_recipients = {}
    subject_re = re.compile(subject_pattern, re.I)

    for fp in logs:
        if verbose:
            print(f'[LOG] Analizando {fp}...', flush=True)
        for line in read_log(fp):
            if cutoff_str and len(line) >= 10 and line[:4].isdigit():
                if line[:10] < cutoff_str:
                    continue

            # 1. Rastrear eventos de llegada / reinyección (<=)
            m = ENTRY_RE.match(line)
            if m:
                exim_id, sender, rest = m.groups()

                ip_m = IP_RE.search(rest)
                if ip_m:
                    source_ips[exim_id] = ip_m.group(1)

                if allowed_senders:
                    domain = sender.lower().rsplit('@', 1)[-1]
                    if domain not in allowed_senders:
                        continue

                if allowed_sender_patterns:
                    sender_lower = sender.lower()
                    if not any(pat.lower() in sender_lower for pat in allowed_sender_patterns):
                        continue

                t = re.search(r'\bT="([^"]*)"', rest)
                if not t:
                    continue

                raw_subject = t.group(1)
                decoded_subj = decode_subject(raw_subject)

                if not subject_re.search(decoded_subj) and not subject_re.search(raw_subject):
                    continue

                parent_m = re.search(r'\bR=([A-Za-z0-9]{5,}-[A-Za-z0-9]+-[A-Za-z0-9]+)\b', rest)
                parent_id = parent_m.group(1) if parent_m else ''
                msgid_m = re.search(r'\bid=([^\s]+)', rest)
                msg_id = msgid_m.group(1).strip('<>') if msgid_m else ''
                src_ip = ip_m.group(1) if ip_m else source_ips.get(parent_id, '')
                r_m = re.search(r'\bfor\s+(.+)$', rest)

                raw_messages[exim_id] = {
                    'sender': sender,
                    'subject': decoded_subj or raw_subject,
                    'source_ip': src_ip,
                    'recipient': r_m.group(1).strip() if r_m else '',
                    'parent_id': parent_id,
                    'msg_id': msg_id
                }
                continue

            # 2. Rastrear estado de entrega (=>, **, ==)
            sm = STATUS_RE.match(line)
            if sm:
                eid, flag, rest = sm.groups()
                rcpt_m = re.search(r'<([^>]+)>', rest)
                if rcpt_m:
                    delivery_recipients[eid] = rcpt_m.group(1)

                if flag == '**':
                    reason = rest.split(':', 1)[-1].strip() if ':' in rest else rest
                    delivery_status[eid] = ('RECHAZADO', reason[:60])
                elif flag in ('=>', '->'):
                    if '/dev/null' in rest or 'blackhole' in rest:
                        delivery_status[eid] = ('DESCARTADO_FILTRO', '/dev/null (antispam)')
                    elif 'dovecot' in rest or 'virtual_delivery' in rest or 'mail_spool' in rest:
                        delivery_status[eid] = ('ENTREGADO_BUZON', rest.split()[0])
                    elif 'spamcheck' in rest or 'spam-scanner' in rest:
                        delivery_status[eid] = ('EN_ESCANER', 'spamcheck_pipe')
                    else:
                        delivery_status[eid] = ('ENTREGADO_OTRO', rest.split()[0])
                elif flag == '==':
                    delivery_status[eid] = ('DIFERIDO_COLA', rest[:50])

    messages = {}
    parent_ids = {info['parent_id'] for info in raw_messages.values() if info.get('parent_id')}

    for eid, info in raw_messages.items():
        if eid in parent_ids:
            continue
        if not info.get('source_ip') and info.get('parent_id') in source_ips:
            info['source_ip'] = source_ips[info['parent_id']]

        st = delivery_status.get(eid) or delivery_status.get(info.get('parent_id'), ('DESCONOCIDO', 'sin datos'))
        info['delivery_status'] = st
        info['delivery_rcpt'] = delivery_recipients.get(eid) or delivery_recipients.get(info.get('parent_id')) or info.get('recipient')
        messages[eid] = info

    stats = Counter(info['delivery_status'][0] for info in messages.values())

    return messages, raw_messages, stats


def find_mail_dirs():
    """Detecta los directorios base de correo compatibles con cPanel (/home, /home2...), DirectAdmin y vmail."""
    base_dirs = []
    home_roots = sorted(glob.glob('/home*') + glob.glob('/usr/home*'))
    for hroot in home_roots:
        if not os.path.isdir(hroot):
            continue
        bname = os.path.basename(hroot)
        if bname.startswith(('home.bak', 'home_bak', 'home-bak')):
            continue
        for udir in glob.glob(os.path.join(hroot, '*')):
            if not os.path.isdir(udir):
                continue
            for sub in ('mail', 'imap', 'Maildir'):
                p = os.path.join(udir, sub)
                if os.path.isdir(p):
                    base_dirs.append(p)
    if os.path.isdir('/var/vmail'):
        base_dirs.append('/var/vmail')
    return sorted(set(base_dirs))


def header_identifiers(path, byte_limit=131072):
    """Extrae IDs de Exim, Message-ID, Subject y Sender del encabezado de un correo."""
    try:
        with open(path, 'rb') as f:
            buf = bytearray()
            for line in f:
                buf.extend(line)
                if line in (b'\n', b'\r\n') or len(buf) > byte_limit:
                    break
    except (OSError, PermissionError):
        return set(), set(), '', ''
    head = bytes(buf).decode('latin1', errors='replace')
    eids = set(EXIM_RE.findall(head))
    msg_ids = set(re.findall(r'(?i)\bmessage-id:\s*<?([^>\s]+)>?', head))
    subj_m = re.search(r'(?i)\bsubject:\s*([^\r\n]+)', head)
    subj = decode_subject(subj_m.group(1).strip()) if subj_m else ''
    from_m = re.search(r'(?i)\b(?:from|return-path):\s*([^\r\n]+)', head)
    sender = from_m.group(1).strip('<> ') if from_m else ''
    return eids, msg_ids, subj, sender


def find_message_file_targeted(info, eid, userdomains, userhomes):
    """Busca directamente en el buzón físico correspondiente al destinatario del correo."""
    rcpt = info.get('delivery_rcpt') or info.get('recipient') or ''
    local_part, domain, folder = parse_recipient(rcpt)
    if not domain or not local_part:
        return None

    candidate_homes = []
    user = userdomains.get(domain)
    if user and user in userhomes:
        candidate_homes.append(userhomes[user])

    # Buscar en particiones /home*, /usr/home*, etc.
    if not candidate_homes:
        for p in glob.glob(f'/home*/*/mail/{domain}') + glob.glob(f'/usr/home*/*/mail/{domain}'):
            candidate_homes.append(os.path.dirname(os.path.dirname(p)))
        if not candidate_homes and user:
            for p in glob.glob(f'/home*/{user}') + glob.glob(f'/usr/home*/{user}'):
                candidate_homes.append(p)

    search_dirs = []
    for chome in candidate_homes:
        candidate_bases = [
            os.path.join(chome, 'mail', domain, local_part),
            os.path.join(chome, 'mail', local_part),
            os.path.join(chome, 'imap', domain, local_part, 'Maildir'),
            os.path.join(chome, 'Maildir'),
        ]
        # En cPanel la cuenta principal del usuario (ej. bequest@bequest.com.mx) se almacena directamente en /home/bequest/mail/
        if user and local_part.lower() == user.lower():
            candidate_bases.append(os.path.join(chome, 'mail'))

        for mbox_base in candidate_bases:
            if not os.path.isdir(mbox_base):
                continue

            subfolders = ['', '.spam', '.Junk', '.Spam', '.Trash', '.INBOX.spam', '.INBOX.junk']
            try:
                for entry in os.listdir(mbox_base):
                    if entry.startswith('.') and os.path.isdir(os.path.join(mbox_base, entry)):
                        if entry not in subfolders:
                            subfolders.append(entry)
            except OSError:
                pass

            for sub in subfolders:
                fpath = os.path.join(mbox_base, sub) if sub else mbox_base
                for leaf in ('new', 'cur'):
                    leaf_path = os.path.join(fpath, leaf)
                    if os.path.isdir(leaf_path) and leaf_path not in search_dirs:
                        search_dirs.append(leaf_path)

    target_eids = {eid}
    if info.get('parent_id'):
        target_eids.add(info['parent_id'])
    target_msgid = info.get('msg_id', '').lower().strip('<>')
    target_subj = decode_subject(info.get('subject', '')).lower()
    target_sender = (info.get('sender', '') or '').lower().strip('<> ')

    for sdir in search_dirs:
        try:
            for fname in os.listdir(sdir):
                fpath = os.path.join(sdir, fname)
                if not os.path.isfile(fpath):
                    continue
                eids, msg_ids, file_subj, file_sender = header_identifiers(fpath)

                # 1. Coincidencia por ID de Exim
                if eids & target_eids:
                    return fpath

                # 2. Coincidencia por Message-ID
                if target_msgid and target_msgid in {m.lower().strip('<>') for m in msg_ids}:
                    return fpath

                # 3. Coincidencia en el buzón dirigido por Asunto y Remitente
                if target_subj and file_subj and (target_subj in file_subj.lower() or file_subj.lower() in target_subj):
                    if not target_sender or (target_sender in file_sender.lower()):
                        return fpath
        except OSError:
            continue

    return None


def parse_doveadm_fetch_bytes(raw_bytes):
    """Convierte la salida de doveadm fetch ('hdr body' o 'raw') a un mensaje RFC 822 en bytes."""
    if not raw_bytes:
        return None
    if b'hdr:\n' in raw_bytes and b'\nbody:\n' in raw_bytes:
        parts = raw_bytes.split(b'hdr:\n', 1)[1]
        hdr_part, body_part = parts.split(b'\nbody:\n', 1)
        return hdr_part.strip() + b'\n\n' + body_part
    return raw_bytes


def fetch_message_via_doveadm(rcpt, eid=None, msg_id=None, subject=None):
    """Recupera el correo directamente usando doveadm (soporta mdbox, sdbox y Maildir)."""
    doveadm_cmd = shutil.which('doveadm')
    if not doveadm_cmd:
        for p in ('/usr/bin/doveadm', '/usr/local/bin/doveadm', '/bin/doveadm'):
            if os.path.exists(p):
                doveadm_cmd = p
                break
    if not doveadm_cmd:
        return None

    lp, dom, _ = parse_recipient(rcpt)
    if not lp or not dom:
        return None
    full_user = f"{lp}@{dom}"

    # Construir consultas posibles ordenadas por precisión
    queries = []
    if msg_id:
        clean_mid = msg_id.strip('<>')
        queries.append(['HEADER', 'Message-ID', clean_mid])
    if eid:
        queries.append(['HEADER', 'Received', eid])
    if subject:
        clean_subj = decode_subject(subject)
        queries.append(['HEADER', 'Subject', clean_subj])

    for q in queries:
        # 1. Probar primero en mailbox INBOX
        try:
            cmd = [doveadm_cmd, 'fetch', '-u', full_user, 'hdr body', 'mailbox', 'INBOX'] + q
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=4)
            if res.returncode == 0 and res.stdout and b'body:' in res.stdout:
                parsed = parse_doveadm_fetch_bytes(res.stdout)
                if parsed:
                    return parsed
        except Exception:
            pass

        # 2. Probar en cualquier buzón (por si está en .spam o papelera)
        try:
            cmd = [doveadm_cmd, 'fetch', '-u', full_user, 'hdr body'] + q
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=4)
            if res.returncode == 0 and res.stdout and b'body:' in res.stdout:
                parsed = parse_doveadm_fetch_bytes(res.stdout)
                if parsed:
                    return parsed
        except Exception:
            pass

    return None


def maildir_files(base_dirs, cutoff_ts, progress, verbose=False):
    """Genera rutas de archivos en Maildir recientes en cur/, new/ y subcarpetas."""
    scanned = 0
    for base in base_dirs:
        for root, dirs, files in os.walk(base, followlinks=False):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
            if os.path.basename(root) not in ('cur', 'new'):
                continue

            for name in files:
                path = os.path.join(root, name)
                try:
                    mtime = os.path.getmtime(path)
                    if mtime < cutoff_ts:
                        name_ts = int(name.split('.', 1)[0]) if name.split('.', 1)[0].isdigit() else 0
                        if name_ts < cutoff_ts:
                            continue
                except (OSError, ValueError):
                    continue
                scanned += 1
                if verbose and scanned % progress == 0:
                    print(f'[PROGRESO] {scanned:,} archivos revisados en buzones...', flush=True)
                yield path

            dirs.clear()


def parse_extracted_rows(info, exim_id, raw, path):
    """Parsea el mensaje y devuelve las filas estructuradas con enlaces y metadatos."""
    message, links = links_from_message(raw)

    # Destinatarios sin duplicados
    rcpts_list = []
    if info.get('delivery_rcpt'):
        rcpts_list.append(info['delivery_rcpt'])
    elif info.get('recipient'):
        rcpts_list.append(info['recipient'])
    for h in (message.get_all('To', []) or []) + (message.get_all('Delivered-To', []) or []):
        for addr in str(h).split(','):
            c = addr.strip('<> ')
            if c and c not in rcpts_list:
                rcpts_list.append(c)
    recipients = ', '.join(rcpts_list) if rcpts_list else 'Desconocido'

    raw_subj = message.get('Subject') or info.get('subject') or ''
    subj = decode_subject(str(raw_subj))

    log_ip = info.get('source_ip', '')
    real_ip, gateway_ip = extract_ips_from_message(message, log_ip)

    envelope_sender = info.get('sender') or (message.get('Return-Path') or '').strip('<> ')
    header_from = str(make_header(decode_header(str(message.get('From') or '')))).strip()

    rows = []
    for url, text in links:
        try:
            host = (urlsplit(url).hostname or '').lower()
        except ValueError:
            host = ''
        is_action = bool(ACTION_RE.search(text) or ACTION_RE.search(url))
        is_image = bool(re.search(r'\.(png|jpe?g|gif|svg|ico|webp)(\?.*)?$', url, re.I))

        rows.append({
            'server': socket.gethostname(),
            'exim_id': exim_id,
            'sender': envelope_sender,
            'sender_from': header_from,
            'recipient': recipients,
            'subject': subj,
            'source_ip': real_ip,
            'gateway_ip': gateway_ip,
            'url': url,
            'url_host': host,
            'anchor_text': text,
            'action_link': 'SI' if is_action else 'NO',
            'is_image': 'SI' if is_image else 'NO',
            'mail_file': path
        })
    meta = {
        'real_ip': real_ip,
        'gateway_ip': gateway_ip,
        'sender': envelope_sender,
        'sender_from': header_from,
        'recipient': recipients,
        'subject': subj,
        'mail_file': path
    }
    return rows, meta


def main():
    ap = argparse.ArgumentParser(
        description='Extrae dominios y enlaces de phishing recibidos en Exim/Maildir (solo lectura).'
    )
    ap.add_argument('--days', type=int, default=5, help='Antigüedad máxima en días para analizar (por defecto: 5)')
    ap.add_argument('--subject', default=DEFAULT_SUBJECT_RE, help='Expresión regular para filtrar por asunto del correo')
    ap.add_argument('--sender', action='append', help='Filtrar por remitente específico o patrón (ej. usuario@dominio.com)')
    ap.add_argument('--sender-domain', action='append', help='Filtrar por dominio del remitente')
    ap.add_argument('--all-senders', action='store_true', default=False, help='Evaluar todos los remitentes sin filtrar')
    ap.add_argument('--verbose', action='store_true', help='Mostrar progreso detallado de lectura de logs y buzones')
    ap.add_argument('--csv', action='store_true', help='Exportar resultados a archivos CSV')
    ap.add_argument('--out', default=None, help='Prefijo para los archivos CSV de salida (activa --csv)')
    ap.add_argument('--eml', help='Modo de prueba local con archivo .eml individual')
    ap.add_argument('--progress', type=int, default=2000, help='Frecuencia de notificación en modo verbose')
    ap.add_argument('--queue-limit', type=int, default=200, help='Máximo de mensajes en cola a consultar')
    args = ap.parse_args()

    if args.days < 1 or args.progress < 1:
        ap.error('--days y --progress deben ser enteros positivos')

    export_csv = args.csv or bool(args.out)
    if export_csv and not args.out:
        args.out = '/root/phishing_links' if (hasattr(os, 'geteuid') and os.geteuid() == 0) else './phishing_links'

    counts = Counter()
    hosts = Counter()
    action_counts = Counter()
    action_hosts = Counter()
    senders_counter = Counter()
    froms_map = {}
    ips_counter = Counter()
    gateways_counter = Counter()

    matches = {}
    all_extracted_rows = []
    msg_metadata = {}
    msg_links_map = {}

    if args.eml:
        try:
            raw = Path(args.eml).read_bytes()
        except OSError as err:
            print(f'[ERROR] No se pudo abrir {args.eml}: {err}', file=sys.stderr)
            return 1

        ids = EXIM_RE.findall(raw.decode('latin1', errors='replace').split('\n\n', 1)[0])
        eid = ids[0] if ids else (ids[-1] if ids else 'EML_TEST')
        messages = {eid: {'sender': '', 'recipient': '', 'subject': '', 'source_ip': '', 'delivery_status': ('EML', 'prueba local')}}
        matches[eid] = (raw, args.eml)
    else:
        log_patterns = [
            '/var/log/exim_mainlog*',
            '/var/log/exim/mainlog*',
            '/var/log/exim4/mainlog*'
        ]
        logs = []
        for pat in log_patterns:
            logs.extend(glob.glob(pat))
        logs = sorted(set(logs))

        if not logs:
            print('[ERROR] No se encontraron logs de Exim. Usa --eml para pruebas locales.', file=sys.stderr)
            return 2

        cutoff_date = dt.datetime.now() - dt.timedelta(days=args.days)
        cutoff_str = cutoff_date.strftime('%Y-%m-%d')
        cutoff_ts = (dt.datetime.now() - dt.timedelta(days=args.days + 1)).timestamp()

        allowed_senders = {s.lower().lstrip('@') for s in args.sender_domain} if args.sender_domain else set()
        messages, raw_messages, delivery_stats = select_ids(
            logs, allowed_senders, args.subject, cutoff_str, args.verbose, allowed_sender_patterns=args.sender
        )

        if not messages:
            print('=' * 75)
            print('  DOMINIOS Y ENLACES DE PHISHING')
            print('=' * 75)
            print(f'[*] No se detectaron correos sospechosos en los últimos {args.days} días.')
            print('=' * 75)
            return 0

        # 1. Cola de Exim
        checked_queue = 0
        for eid in list(messages):
            if checked_queue >= args.queue_limit:
                break
            checked_queue += 1
            try:
                result = subprocess.run(
                    ['exim', '-Mvb', eid],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=3
                )
                if result.returncode == 0 and result.stdout:
                    matches[eid] = (result.stdout, f'COLA:{eid}')
            except (OSError, subprocess.TimeoutExpired, FileNotFoundError):
                continue

        # 2. Búsqueda Dirigida en Buzones (Dovecot / Maildir / mdbox)
        userdomains = load_userdomains()
        userhomes = load_userhomes()

        pending_eids = [eid for eid in messages if eid not in matches and messages[eid]['delivery_status'][0] == 'ENTREGADO_BUZON']
        for eid in pending_eids:
            minfo = messages[eid]
            rcpt = minfo.get('delivery_rcpt') or minfo.get('recipient')
            subj = minfo.get('subject')
            mid = minfo.get('msg_id')

            # 2.1. Intentar recuperación nativa vía doveadm (soporta mdbox, sdbox y Maildir)
            if rcpt:
                raw_doveadm = fetch_message_via_doveadm(rcpt, eid=eid, msg_id=mid, subject=subj)
                if raw_doveadm:
                    matches[eid] = (raw_doveadm, f'DOVECOT:{rcpt}')
                    continue

            # 2.2. Intentar búsqueda en disco en buzón Maildir físico
            fpath = find_message_file_targeted(minfo, eid, userdomains, userhomes)
            if fpath:
                try:
                    raw = Path(fpath).read_bytes()
                    matches[eid] = (raw, fpath)
                except OSError:
                    pass

        # 3. Barrido General en Maildirs (fallback)
        target_eids = set(messages.keys()) - set(matches.keys())
        if target_eids:
            mail_bases = find_mail_dirs()
            if mail_bases:
                id_to_main_eid = {}
                msgid_to_main_eid = {}
                for eid in target_eids:
                    info = messages[eid]
                    id_to_main_eid[eid] = eid
                    if info.get('parent_id'):
                        id_to_main_eid[info['parent_id']] = eid
                    if info.get('msg_id'):
                        msgid_to_main_eid[info['msg_id'].lower().strip('<>')] = eid

                for path in maildir_files(mail_bases, cutoff_ts, args.progress, args.verbose):
                    if not target_eids:
                        break

                    eids, msg_ids, file_subj, file_sender = header_identifiers(path)
                    candidate_eids = set()
                    for eid in eids:
                        if eid in id_to_main_eid:
                            candidate_eids.add(id_to_main_eid[eid])
                    for mid in msg_ids:
                        mid_clean = mid.lower().strip('<>')
                        if mid_clean in msgid_to_main_eid:
                            candidate_eids.add(msgid_to_main_eid[mid_clean])

                    matched_now = candidate_eids & target_eids
                    if not matched_now and file_subj:
                        for teid in list(target_eids):
                            tinfo = messages[teid]
                            tsubj = decode_subject(tinfo.get('subject', '')).lower()
                            tsender = (tinfo.get('sender', '') or '').lower().strip('<> ')
                            if tsubj and (tsubj in file_subj.lower() or file_subj.lower() in tsubj):
                                if not tsender or tsender in file_sender.lower():
                                    matched_now.add(teid)
                                    break
                    if not matched_now:
                        continue

                    try:
                        raw = Path(path).read_bytes()
                    except OSError:
                        continue

                    for meid in matched_now:
                        if meid not in matches:
                            matches[meid] = (raw, path)
                            target_eids.discard(meid)

    # 4. Extracción de enlaces de correos recuperados
    for eid, (raw, path) in matches.items():
        try:
            rows, meta = parse_extracted_rows(messages.get(eid, {}), eid, raw, path)
        except Exception:
            continue

        msg_metadata[eid] = meta
        msg_links_map[eid] = rows

        env_sender = meta['sender']
        hdr_from = meta['sender_from']
        real_ip = meta['real_ip']
        gw_ip = meta['gateway_ip']

        if env_sender:
            senders_counter[env_sender] += 1
            if hdr_from and hdr_from != env_sender:
                froms_map[env_sender] = hdr_from
        if real_ip:
            ips_counter[real_ip] += 1
        if gw_ip:
            gateways_counter[gw_ip] += 1

        for r in rows:
            all_extracted_rows.append(r)
            counts[r['url']] += 1
            if r['url_host']:
                hosts[r['url_host']] += 1
            if r['action_link'] == 'SI':
                action_counts[r['url']] += 1
                if r['url_host']:
                    action_hosts[r['url_host']] += 1

    # ==========================
    # SALIDA FINAL DETALLADA
    # ==========================
    print('=' * 75)
    print('  AUDITORÍA DE PHISHING EN EXIM / MAILDIR')
    print('=' * 75)
    if counts or msg_metadata:
        if senders_counter:
            print('REMITENTES DETECTADOS (ENVELOPE-FROM Y CABECERA):')
            for snd, n in senders_counter.most_common():
                hdr_info = f' [De: {froms_map[snd]}]' if snd in froms_map else ''
                print(f'  • {snd:<40} ({n} correos){hdr_info}')

        if ips_counter:
            print('\nIPS ORIGEN DETECTADAS (ATACANTES / ENVÍO):')
            for ip, n in ips_counter.most_common():
                gw_str = f' [Gateway/Relay: {", ".join(gateways_counter.keys())}]' if gateways_counter else ''
                print(f'  • {ip:<18} ({n} envíos){gw_str}')

        if action_hosts:
            print('\nDOMINIOS DE PHISHING (ENLACES DE ACCIÓN):')
            for host, n in action_hosts.most_common():
                print(f'  • {host:<40} ({n} enlaces)')

        if action_counts:
            print('\nENLACES PRINCIPALES (URLs DE ACCIÓN / PHISHING):')
            for url, n in action_counts.most_common():
                print(f'  • {url}')

        other_hosts = set(hosts.keys()) - set(action_hosts.keys())
        if other_hosts:
            print('\nOTROS DOMINIOS EN EL CUERPO (RECURSOS / SEÑUELOS):')
            for h in sorted(other_hosts):
                print(f'  • {h:<40} ({hosts[h]} apariciones)')

        print('\n' + '=' * 75)
        print('  DETALLE DE MENSAJES Y ENLACES (POR CORREO)')
        print('=' * 75)
        for i, (eid, m) in enumerate(msg_metadata.items(), 1):
            ip_str = m['real_ip'] or 'No registrada'
            if m['gateway_ip']:
                ip_str += f' (Gateway/Relay: {m["gateway_ip"]})'
            print(f'  [{i}] ID Exim:      {eid}')
            print(f'      IP Origen:    {ip_str}')
            print(f'      Remitente:    {m["sender"]}')
            if m["sender_from"] and m["sender_from"] != m["sender"]:
                print(f'      De (Header):  {m["sender_from"]}')
            print(f'      Destinatario: {m["recipient"]}')
            print(f'      Asunto:       {m["subject"]}')
            print(f'      Archivo Mail: {m["mail_file"]}')

            links_in_msg = msg_links_map.get(eid, [])
            if links_in_msg:
                print(f'      Enlaces dentro del mensaje ({len(links_in_msg)}):')
                for l in links_in_msg:
                    tag = '[PHISHING/ACCIÓN]' if l['action_link'] == 'SI' else ('[RECURSO/IMAGEN]' if l['is_image'] == 'SI' else '[ENLACE]')
                    print(f'        {tag:<18} {l["url"]}')
                    if l['anchor_text'] and l['anchor_text'] != '(enlace web)':
                        print(f'                            Texto ancla: "{l["anchor_text"]}"')
            else:
                print('      Enlaces:      (Sin enlaces detectados)')
            if i < len(msg_metadata):
                print('      ' + '-' * 65)
    else:
        print('[!] Los archivos de los correos ya no se encuentran en los buzones del servidor')
        print('    (fueron descargados por POP3, eliminados por el usuario o purgados por antispam).\n')

        delivered_eids = [eid for eid, info in messages.items() if info.get('delivery_status', ('', ''))[0] == 'ENTREGADO_BUZON']
        if delivered_eids:
            print('ÚLTIMOS CORREOS ENTREGADOS SEGÚN LOGS DE EXIM (PARA REVISIÓN):')
            for eid in delivered_eids[:20]:
                info = messages[eid]
                rcpt = info.get('delivery_rcpt') or info.get('recipient')
                print(f'  • ID Exim: {eid:<25} | IP: {info.get("source_ip", "N/A"):<15} | Destinatario: {rcpt}')
                print(f'    Remitente: {info.get("sender"):<23} | Asunto: {info.get("subject")[:45]}')
    print('=' * 75)

    if export_csv and all_extracted_rows:
        prefix = Path(args.out)
        try:
            prefix.parent.mkdir(parents=True, exist_ok=True)
            details_csv = str(prefix) + '_detalle.csv'
            urls_csv = str(prefix) + '_urls.csv'
            doms_csv = str(prefix) + '_dominios.csv'
            ips_csv = str(prefix) + '_ips.csv'
            senders_csv = str(prefix) + '_remitentes.csv'

            with open(details_csv, 'w', encoding='utf-8', newline='') as out:
                writer = csv.DictWriter(out, fieldnames=CSV_FIELDS)
                writer.writeheader()
                for r in all_extracted_rows:
                    writer.writerow(r)

            with open(urls_csv, 'w', encoding='utf-8', newline='') as f:
                w = csv.writer(f)
                w.writerow(['mensajes', 'url', 'es_accion'])
                for url, count in counts.most_common():
                    w.writerow([count, url, 'SI' if action_counts.get(url) else 'NO'])

            with open(doms_csv, 'w', encoding='utf-8', newline='') as f:
                w = csv.writer(f)
                w.writerow(['apariciones', 'dominio_enlace', 'es_phishing'])
                for host, count in hosts.most_common():
                    w.writerow([count, host, 'SI' if action_hosts.get(host) else 'NO'])

            with open(ips_csv, 'w', encoding='utf-8', newline='') as f:
                w = csv.writer(f)
                w.writerow(['envios', 'ip_origen', 'gateway_relay'])
                for ip, count in ips_counter.most_common():
                    w.writerow([count, ip, ', '.join(gateways_counter.keys()) if gateways_counter else ''])

            with open(senders_csv, 'w', encoding='utf-8', newline='') as f:
                w = csv.writer(f)
                w.writerow(['correos', 'remitente_envelope', 'cabecera_from'])
                for snd, count in senders_counter.most_common():
                    w.writerow([count, snd, froms_map.get(snd, '')])

            print(f'\n[✓] Reportes CSV exportados en:')
            print(f'    • {details_csv}')
            print(f'    • {ips_csv}')
            print(f'    • {senders_csv}')
            print(f'    • {urls_csv}')
            print(f'    • {doms_csv}')
        except Exception as err:
            print(f'[!] Error al exportar CSV: {err}', file=sys.stderr)

    return 0


if __name__ == '__main__':
    sys.exit(main())
