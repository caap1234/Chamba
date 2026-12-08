#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Suite de pruebas unitarias, regresión y compatibilidad para investigators/."""

import ast
import bz2
import datetime as dt
import importlib
import io
import re
import tracemalloc
import gzip
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INV_DIR = os.path.join(REPO_ROOT, 'investigators')

SCRIPTS = [
    '01_abuse_mail_investigator.py',
    '02_web_access_investigator.py',
    '03_malware_file_investigator.py',
    '04_account_access_investigator.py',
    '05_abuse_evidence_collector.py',
    '06_dns_domain_investigator.py',
    '07_suspicious_activity_correlator.py',
    '08_windows_server_investigator.py',
    '09_service_health_check.py',
    '10_dns_subdomain_changes_investigator.py',
    'run_investigator.py',
]


def run_script(script_name, args):
    path = os.path.join(INV_DIR, script_name)
    proc = subprocess.Popen(
        [sys.executable, path] + args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    out_b, err_b = proc.communicate(timeout=30)
    return (
        proc.returncode,
        out_b.decode('utf-8', 'replace'),
        err_b.decode('utf-8', 'replace'),
    )


class TestCompatibilityAndSyntax(unittest.TestCase):
    def test_all_scripts_compile_and_help(self):
        for s in SCRIPTS:
            p = os.path.join(INV_DIR, s)
            self.assertTrue(os.path.isfile(p), "Missing script: %s" % s)
            with open(p, 'r', encoding='utf-8') as fh:
                src = fh.read()
            parse_options = {'feature_version': (3, 6)} if sys.version_info >= (3, 8) else {}
            tree = ast.parse(src, filename=p, **parse_options)
            # Verificar sin f-strings (JoinedStr) para compatibilidad Python 2.7
            for node in ast.walk(tree):
                self.assertNotIsInstance(
                    node,
                    ast.JoinedStr,
                    "f-string encontrado en %s (incompatible con Python 2.7/3.5)" % s,
                )
            # Verificar sin gzip.BadGzipFile (solo Python 3.8+)
            self.assertNotIn('BadGzipFile', src, "BadGzipFile encontrado en %s" % s)
            # Verificar --help funciona
            rc, out, err = run_script(s, ['--help'])
            self.assertEqual(rc, 0, "--help falló en %s: %s" % (s, err))
            self.assertTrue(len(out.strip()) > 20, "--help vacío en %s" % s)

    def test_run_sh_syntax_and_help(self):
        sh_path = os.path.join(INV_DIR, 'run.sh')
        p1 = subprocess.Popen(['bash', '-n', sh_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        _, err = p1.communicate()
        self.assertEqual(p1.returncode, 0, "bash -n falló: %s" % err)

        p2 = subprocess.Popen(['bash', sh_path, '--help'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, _ = p2.communicate()
        self.assertEqual(p2.returncode, 0)
        self.assertIn(b'Uso: run.sh', out)


class TestInvestigator04AccountAccess(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='test_inv04_')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_failed_login_not_counted_as_success_and_sso_correlation(self):
        # Probar funciones internas directamente importando 04
        sys.path.insert(0, INV_DIR)
        try:
            mod = __import__('04_account_access_investigator')
        finally:
            sys.path.pop(0)

        # 1. Fecha numérica cPanel
        d = mod.parse_cpanel_date('11/02/2026:16:04:03 -0000')
        self.assertIsNotNone(d)
        self.assertEqual((d.year, d.month, d.day), (2026, 11, 2))

        # 2. XFF: peer loopback (proxy local confiable, pero XFF no verificado hasta corroborar) vs peer externo
        xff_ok = mod.extract_ip_chain('127.0.0.1', '"X-Forwarded-For: 198.51.100.77, 10.0.0.2"')
        self.assertTrue(xff_ok['xff_trusted_proxy'])
        self.assertFalse(xff_ok['xff_verified'])
        self.assertEqual(xff_ok['origin_ip'], '198.51.100.77')
        self.assertEqual(xff_ok['connection_ip'], '127.0.0.1')

        xff_untrusted = mod.extract_ip_chain('203.0.113.9', '"X-Forwarded-For: 198.51.100.77"')
        self.assertFalse(xff_untrusted['xff_verified'])
        self.assertEqual(xff_untrusted['origin_ip'], '203.0.113.9')

        # 3. Clasificación SSO / path=form / possessed / API
        mechs_sso = mod.classify_cpanel_auth_mechanism('whostmgrd', '/cpsess123/json-api/create_user_session', 'possessed by root')
        self.assertIn('SSO', mechs_sso)
        self.assertIn('API', mechs_sso)
        self.assertIn('possessed/suplantación', mechs_sso)

        mechs_form = mod.classify_cpanel_auth_mechanism('cpaneld', '/login/?path=form', 'POST')
        self.assertIn('form (path=form)', mechs_form)

        # 4. Actor vs cuenta efectiva
        actor, eff, role = mod.extract_actors_from_cpanel('cliente1', 'possessed by root')
        self.assertEqual(actor, 'root')
        self.assertEqual(eff, 'cliente1')
        self.assertEqual(role, 'root')

        # 5. Redacción de secretos
        red = mod.redact_sensitive('GET /cpsess99887766/execute/Email?token=secret123&session_id=abc')
        self.assertNotIn('cpsess99887766', red)
        self.assertNotIn('secret123', red)
        self.assertIn('cpsess[REDACTED]', red)

        # 6. SSH Invalid user sin 'for'
        m_inv = mod.SSH_INVALID_USER_RE.match('Invalid user admin123 from 198.51.100.44 port 51234')
        self.assertIsNotNone(m_inv)
        self.assertEqual(m_inv.groups(), ('admin123', '198.51.100.44'))


class TestInvestigator10DnsSubdomainChanges(unittest.TestCase):
    def test_classification_and_date_filter(self):
        sys.path.insert(0, INV_DIR)
        try:
            mod = __import__('10_dns_subdomain_changes_investigator')
        finally:
            sys.path.pop(0)

        # /unpark debe ser ELIMINACIÓN, no CREACIÓN
        lbl, cat = mod.classify_action('/cpsess123/execute/ParkedDomain/unpark?domain=test.com', 'POST')
        self.assertIn('ELIMINACIÓN', lbl)
        self.assertEqual(cat, 'MUTATION')

        # fetchzone_records debe ser QUERY
        lbl_q, cat_q = mod.classify_action('/cpsess123/execute/DNS/fetchzone_records?domain=test.com', 'GET')
        self.assertEqual(cat_q, 'QUERY')

        # 302 y 403 no son REQUEST_2XX
        self.assertEqual(mod.classify_outcome(302, 'MUTATION'), 'REDIRECT')
        self.assertEqual(mod.classify_outcome(403, 'MUTATION'), 'FAILED')
        self.assertEqual(mod.classify_outcome(200, 'MUTATION'), 'REQUEST_2XX')

        # --date 2026-10-15 no debe coincidir con 2025-10-15
        parsed_df = mod.parse_date_filter('2026-10-15')
        dt_2025 = mod.parse_cpanel_date('10/15/2025:12:00:00 -0000')
        dt_2026 = mod.parse_cpanel_date('10/15/2026:12:00:00 -0000')
        self.assertFalse(mod.event_matches_date_filter(dt_2025, parsed_df))
        self.assertTrue(mod.event_matches_date_filter(dt_2026, parsed_df))


class TestInvestigator02And03And05(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='test_inv_multi_')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_03_malware_double_ext_and_hex_regex(self):
        shell_path = os.path.join(self.tmp, 'shell.php.jpg')
        with open(shell_path, 'w') as fh:
            fh.write('<?php eval(base64_decode("aGVsbG8=")); ?>\n')
        rc, out, err = run_script('03_malware_file_investigator.py', ['--path', self.tmp, '--days', '1', '--no-check-persistence'])
        self.assertEqual(rc, 0, "03 falló: %s" % err)
        self.assertIn('shell.php.jpg', out)
        self.assertIn('FUENTE', out.upper())

    def test_05_exact_ip_and_max_lines_zero(self):
        log_file = os.path.join(self.tmp, 'sample.log')
        with gzip.open(log_file + '.gz', 'wb') as gz:
            gz.write(b'192.0.2.10 - other\n192.0.2.1 - exact\n')
        rc, out, err = run_script(
            '05_abuse_evidence_collector.py',
            ['--case-id', 'IRIS-1', '--abuse-type', 'spam', '--ip', '192.0.2.1', '--log-files', log_file + '.gz', '--output', os.path.join(self.tmp, 'evidence.txt')],
        )
        self.assertEqual(rc, 0, "05 falló: %s" % err)
        with open(os.path.join(self.tmp, 'evidence.txt'), encoding='utf-8') as stream:
            out = stream.read()
        self.assertIn('192.0.2.1 - exact', out)
        self.assertNotIn('192.0.2.10 - other', out)
        self.assertNotIn('[01]', out)
        mod = investigator(4)
        with mock.patch.object(mod, 'log_paths') as discover:
            self.assertEqual(mod.extract_log_snippets([log_file + '.gz'], max_lines=0), [])
        discover.assert_not_called()

    def test_02_zero_matches_produces_no_fallback_evidence(self):
        domlog = os.path.join(self.tmp, 'cliente.com')
        with open(domlog, 'w') as fh:
            fh.write('198.51.100.5 - - [02/Nov/2026:10:00:00 +0000] "GET /index.php HTTP/1.1" 200 123 "-" "Mozilla/5.0"\n')
        rc, out, err = run_script('02_web_access_investigator.py', ['--log-path', domlog, '--post-only', '--days', '3650'])
        self.assertEqual(rc, 0, "02 falló: %s" % err)
        self.assertNotIn('GET /index.php', out)

    def test_07_runs_without_nameerror(self):
        mod = investigator(6)
        with mock.patch.object(mod, 'log_paths', return_value=[]):
            out = invoke(mod, '--server', 'generic', '--ip', '198.51.100.99', '--hours', '1')
        self.assertIn('FUENTE', out.upper())

    def test_08_offline_iis_w3c(self):
        iis_log = os.path.join(self.tmp, 'u_ex261102.log')
        with open(iis_log, 'w') as fh:
            fh.write('#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status\n')
            fh.write('2026-11-02 12:00:00 10.0.0.1 POST /cmd.aspx - 443 - 198.51.100.8 Mozilla/5.0 200\n')
        rc, out, err = run_script('08_windows_server_investigator.py', ['--mode', 'offline', '--iis-dir', self.tmp, '--days', '3650'])
        self.assertEqual(rc, 0, "08 falló: %s" % err)
        self.assertIn('/cmd.aspx', out)
        self.assertNotIn('[01]', out)


def investigator(index):
    with mock.patch.object(sys, 'path', [INV_DIR] + sys.path):
        return importlib.import_module(SCRIPTS[index][:-3])


def invoke(mod, *args):
    output = io.StringIO()
    with mock.patch.object(sys, 'argv', [mod.__file__] + list(args)), redirect_stdout(output):
        mod.main()
    return output.getvalue()


def access(stamp, uri, status=200, peer='203.0.113.9', user='cliente', extra='', method='POST'):
    return '%s - %s [%s] "%s %s HTTP/1.1" %d 42 "-" "Synthetic" %s\n' % (
        peer, user, stamp, method, uri, status, extra)


def iris_notes(output):
    return re.split(r'^--- \[NOTA IRIS(?: \d+)?\] Fuente: ', output, flags=re.M)[1:]


class LogFixtures(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tmp = directory.name
        self.local = dt.datetime.now().replace(microsecond=0) - dt.timedelta(minutes=5)
        self.utc = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0) - dt.timedelta(minutes=5)
        self.stamp = self.utc.strftime('%m/%d/%Y:%H:%M:%S +0000')

    def log(self, name, contents):
        path = os.path.join(self.tmp, name)
        opener = gzip.open if name.endswith('.gz') else bz2.open if name.endswith('.bz2') else open
        with opener(path, 'wb') as stream:
            stream.write(contents.encode('utf-8'))
        return path

    def account(self, paths, *args):
        mod = investigator(3)
        with mock.patch.object(mod, 'setup_stdio'), mock.patch.object(
            mod, 'get_log_files', side_effect=lambda patterns: paths.get(os.path.basename(patterns[0]), [])
        ), mock.patch.object(mod, 'run_cmd', return_value=(1, '', 'fixture')):
            return invoke(mod, '--server', 'cpanel', *args)

    def subdomains(self, paths, lastlogin, *args):
        mod = investigator(9)
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(mod, 'get_log_files', return_value=paths))
            stack.enter_context(mock.patch.object(mod, 'setup_stdio'))
            stack.enter_context(mock.patch.object(mod, 'detect_server_type', return_value='cpanel'))
            stack.enter_context(mock.patch.object(mod, 'lookup_domain_owner', return_value='cliente'))
            stack.enter_context(mock.patch.object(mod, 'inspect_physical_zone_file',
                                                  return_value={'file_exists': False}))
            stack.enter_context(mock.patch.object(mod.glob, 'glob', return_value=[lastlogin]))
            return invoke(mod, '--no-geo', *args)


class TestSyntheticInvestigations(LogFixtures):
    def test_01_rotations_and_independent_evidence(self):
        stamp = self.local.strftime('%Y-%m-%d %H:%M:%S')
        mail_stamp = (self.utc - dt.timedelta(seconds=60)).strftime('%Y-%m-%dT%H:%M:%SZ')
        account = 'cliente@example.test'
        authenticated = '%s [71] outbound <= %s H=(mx) [198.51.100.7] P=esmtpsa A=dovecot_login:%s\n' % (
            stamp, account, account)
        delivery = '%s outbound => dest@remote.test R=dnslookup\n' % stamp
        self.log('exim', authenticated + delivery +
                 '%s inbound <= %s H=(mx) [198.51.100.7] P=esmtp\n' % (stamp, account) +
                 '%s inbound => local@example.test\n%s bounce <= <> P=local U=mail\n' % (stamp, stamp))
        self.log('exim.1.gz', authenticated + delivery +
                 '%s [71] cwd=/home/fixture/public_html 2 args: exim -t\n' % stamp)
        self.log('exim.2.bz2',
                 '%s localmail <= %s H=(localhost) [127.0.0.1] P=esmtpa A=login:%s\n' %
                 (stamp, account, account) +
                 '%s outbound ** bad@remote.test rejected\n%s outbound == later@remote.test retry\n' %
                 (stamp, stamp))
        os.symlink(os.path.join(self.tmp, 'exim.1.gz'), os.path.join(self.tmp, 'exim.3.gz'))
        late_stamp = (self.utc + dt.timedelta(seconds=30)).strftime('%Y-%m-%dT%H:%M:%SZ')
        self.log('mail.1.gz',
                 '%s host dovecot: imap-login: Login: user=<%s>, rip=198.51.100.7\n' % (mail_stamp, account) +
                 '%s host dovecot: imap-login: Login: user=<%s>, rip=198.51.100.8\n' % (mail_stamp, account) +
                 '%s host dovecot: imap-login: Login: user=<%s>, rip=198.51.100.7\n' % (late_stamp, account) +
                 '%s host dovecot: imap-login: Disconnected (auth failed): user=<%s>, rip=198.51.100.7\n' %
                 (mail_stamp, account))
        uri = '/cpsess987654/webmail/send?token=synthetic-mail-token'
        clf = self.utc.strftime('%d/%b/%Y:%H:%M:%S +0000')
        self.log('web', access(clf, uri, peer='127.0.0.1', user=account,
                               extra='"X-Forwarded-For: 198.51.100.21"') +
                 access(clf, uri, user=account, extra='"X-Forwarded-For: 198.51.100.22"') +
                 access(clf, uri, status=403, user=account) +
                 access(clf, uri, user='other@example.test'))
        args = ['--server', 'cpanel', '--email', account, '--exim-log', os.path.join(self.tmp, 'exim'),
                '--mail-log', os.path.join(self.tmp, 'mail'), '--cpanel-access-log', os.path.join(self.tmp, 'web')]
        rc, out, err = run_script(SCRIPTS[0], args)
        self.assertEqual(rc, 0, err)
        for expected in ('2 envíos salientes, 1 entregas, 1 fallos, 1 diferimientos',
                         'Exim cwd: 1 vinculados', 'Dovecot: 3 éxitos, 1 fallos, 1 accesos previos',
                         'Webmail/XFF: 2 accesos POST', 'Exim: 3 archivos localizados',
                         'origin_ip=198.51.100.21', 'origin_ip=no verificable',
                         '/home/fixture/public_html', 'cpsess[REDACTADO]'):
            self.assertIn(expected, out)
        self.assertRegex(out, r'Exim — identidades autenticadas\n\s+2\s+cliente@example\.test')
        self.assertNotIn('origin_ip=198.51.100.22', out)
        self.assertNotIn('synthetic-mail-token', out)
        self.assertNotIn('inbound <=', out)
        self.assertNotIn('bounce <=', out)
        notes = iris_notes(out)
        self.assertEqual(len(notes), 3)
        for note, source, marker in zip(notes, ('Exim', 'Dovecot', 'Webmail/XFF'),
                                        ('outbound =>', ' imap-login:', 'POST /cpsess')):
            self.assertTrue(note.startswith(source))
            self.assertIn(marker, note)
            self.assertEqual(sum(m in note for m in ('outbound =>', ' imap-login:', 'POST /cpsess')), 1)

    def test_02_exact_file_status_and_time_boundary(self):
        center = self.local.strftime('%Y-%m-%d %H:%M:%S')

        def request(offset, uri, status=403):
            stamp = (self.utc + dt.timedelta(seconds=offset)).strftime('%d/%b/%Y:%H:%M:%S +0000')
            return access(stamp, uri, status)

        path = self.log('domlog', request(-60, '/before/fixture.php?token=synthetic-web') +
                        request(60, '/after/fixture.php') + request(61, '/outside/fixture.php') +
                        request(0, '/wrong-status/fixture.php', 200) + request(0, '/fixture.php.bak'))
        rc, out, err = run_script(SCRIPTS[1], ['--server', 'generic', '--log-path', path,
                                              '--time', center, '--window-minutes', '1',
                                              '--status', '403', '--file', 'fixture.php', '--post-only'])
        self.assertEqual(rc, 0, err)
        self.assertIn('Peticiones en rango: 4; coincidencias: 2;', out)
        self.assertIn('/before/fixture.php', out)
        self.assertIn('/after/fixture.php', out)
        for excluded in ('/outside/', '/wrong-status/', 'fixture.php.bak', 'synthetic-web'):
            self.assertNotIn(excluded, out)

    def test_04_correlates_all_sources_and_rejects_spoofed_filter(self):
        login = '[%s] info [cpaneld] 127.0.0.1 - cliente "/login/?path=form&token=synthetic-form" LOGIN SUCCESS "X-Forwarded-For: 198.51.100.77"\n' % self.stamp
        failed = '[%s] info [cpaneld] 127.0.0.1 - cliente "/cpsess999111/login/?path=form" LOGIN FAILED "X-Forwarded-For: 198.51.100.77"\n' % self.stamp
        sessions = '[%s] info [whostmgrd] 127.0.0.1 NEW cliente: cpsess123456 possessed by root SSO "X-Forwarded-For: 198.51.100.77"\n' % self.stamp
        sessions += '[%s] info [whostmgrd] 203.0.113.9 NEW other: cpsess654321 possessed by reseller1 whm-api\n' % self.stamp
        root_access = access(self.stamp, '/cpsess123456/execute/Email?token=synthetic-api', peer='127.0.0.1',
                             extra='"X-Forwarded-For: 198.51.100.77"')
        spoof = access(self.stamp, '/cpsess999111/execute/Fileman', 403,
                       extra='"X-Forwarded-For: 198.51.100.77"')
        ssh = '%s host sshd[42]: ' % self.utc.strftime('%Y-%m-%dT%H:%M:%SZ')
        accepted = ssh + 'Accepted publickey for cliente from 198.51.100.77 port 41234 ssh2'
        rejected = ssh + 'Failed password for cliente from 198.51.100.77 port 41235 ssh2'
        paths = {'login_log': [self.log('login_log', login + failed)],
                 'session_log': [self.log('session_log.gz', sessions)],
                 'access_log': [self.log('access_log', root_access + spoof +
                                access(self.stamp, '/cpsess654321/execute/Email', user='other'))],
                 'secure': [self.log('secure', accepted + '\n' + rejected + '\n')]}
        out = self.account(paths)
        for label, count in (('Logins Exitosos a Panel', 1), ('Logins Fallidos a Panel', 1),
                             ('Eventos SSO / Session Log', 2), ('Sesiones Correlacionadas (cpsess)', 2),
                             ('Logins Exitosos SSH', 1), ('Intentos Fallidos SSH', 1)):
            self.assertRegex(out, re.escape(label) + r':\s+' + str(count) + r'\b')
        self.assertRegex(out, r'actor=root \| cuenta=cliente \| rol=root .*vía=.*API.*SSO.*possessed.*acciones=1')
        self.assertRegex(out, r'actor=reseller1 \| cuenta=other \| rol=reseller/admin .*acciones=1')
        self.assertIn('form (path=form)', out)
        self.assertIn('198.51.100.77 [peer=127.0.0.1, XFF verificado]', out)
        self.assertIn('203.0.113.9 [XFF=198.51.100.77 no verificado]', out)
        self.assertRegex(out, r'Sesiones sin origen determinado:\s+1\b')
        self.assertNotIn('[001]', out)
        for sensitive in ('synthetic-form', 'synthetic-api', 'cpsess123456', 'cpsess654321', 'cpsess999111'):
            self.assertNotIn(sensitive, out)
        login_note, session_note, access_note, ssh_note = iris_notes(out)
        self.assertIn(failed.strip().replace('cpsess999111', 'cpsess[REDACTED]'), login_note)
        self.assertIn('possessed by root', session_note)
        self.assertIn(root_access.strip().replace('cpsess123456', 'cpsess[REDACTED]').replace(
            'synthetic-api', '[REDACTED]'), access_note)
        self.assertIn(accepted, ssh_note)
        self.assertIn(rejected, ssh_note)
        self.assertNotIn(accepted, login_note + session_note + access_note)
        with open(paths['access_log'][0]) as stream:
            self.assertIn(root_access, stream.read())
        filtered = self.account(paths, '--ip', '198.51.100.77')
        self.assertIn('LOGIN FAILED', filtered)
        self.assertIn(rejected, filtered)
        self.assertNotIn('/execute/Fileman', filtered)
        root_filtered = self.account(paths, '--user', 'root')
        self.assertIn('/execute/Email', root_filtered)
        self.assertNotIn('/execute/Fileman', root_filtered)

    def test_10_rotated_timeline_date_and_four_iris_notes(self):
        def event(second, endpoint, status, year=2026):
            return access('%d-10-15T12:00:%02d' % (year, second),
                          '/cpsess987654/execute/' + endpoint + '?domain=example.test', status)
        success = event(4, 'ParkedDomain/unpark', 200)
        query = event(1, 'DNS/fetchzone_records', 200)
        redirect = event(2, 'ParkedDomain/unpark', 302)
        failed = event(3, 'ParkedDomain/unpark', 403)
        confirmed = '[2026-10-15T12:00:05] add_zone_record domain=example.test'
        internal_query = '[2026-10-15T12:00:06] fetchzone_records domain=example.test'
        lastlogin = '2026-10-15T11:55:00 203.0.113.9'
        paths = [self.log('access_log', success + failed),
                 self.log('access_log.1.gz', query + redirect + success + event(6, 'ParkedDomain/unpark', 200, 2025)),
                 self.log('dnsadmin_log.1.bz2', confirmed + '\n' + internal_query + '\n')]
        out = self.subdomains(paths, self.log('.lastlogin', lastlogin + '\n2025-10-15T11:55:00 203.0.113.8\n'),
                              '--domain', 'example.test', '--date', '2026-10-15', '--check-lastlogin')
        self.assertIn('2 (1 confirmadas, 1 2xx)', out)
        self.assertNotIn('2025-10-15', out)
        self.assertNotIn('cpsess987654', out)
        timeline = [line for line in out.splitlines() if re.match(r'^  2026-10-15T', line)]
        self.assertEqual([line.strip().split(' | ')[0][-2:] for line in timeline], ['%02d' % i for i in range(1, 7)])
        self.assertEqual([re.search(r'\[(\w+)\]', line).group(1) for line in timeline],
                         ['QUERY', 'REDIRECT', 'FAILED', 'REQUEST_2XX', 'CONFIRMED', 'QUERY'])
        self.assertIn('ELIMINACIÓN', timeline[3])
        mutations, other, zones, last = iris_notes(out)
        self.assertEqual(mutations.count(success.strip().replace('cpsess987654', 'cpsess[REDACTED]')), 1)
        self.assertIn(confirmed, mutations)
        self.assertIn(internal_query, other)
        self.assertNotIn(internal_query, mutations)
        self.assertIn(' 302 42 ', other)
        self.assertIn(' 403 42 ', other)
        self.assertIn('Sin archivos de zona', zones)
        self.assertIn(lastlogin, last)
        self.assertNotIn(lastlogin, mutations + other + zones)

    def test_06_dns_commands_fallback_failures_and_local_addresses(self):
        mod = investigator(5)
        ns_answer = ('Server: resolver.test\nAddress: 192.0.2.53#53\n\n'
                     'Name: example.test\nAddresses: 104.16.1.2\n           192.0.2.53\n'
                     '           104.32.1.2\n')
        dig_answer = (';; SERVER: 192.0.2.54#53\nexample.test. 300 IN A 104.16.1.2\n'
                      'example.test. 300 IN A 192.0.2.53\nexample.test. 300 IN A 104.32.1.2\n')

        def command(argv):
            if argv[0] == 'nslookup':
                self.assertEqual(argv, ['nslookup', '-type=A', 'example.test', '192.0.2.53'])
                return 0, ns_answer, ''
            self.assertEqual(argv[0], 'dig')
            qtype = argv[-1]
            if qtype == 'A':
                return (0, dig_answer, '') if '@192.0.2.54' in argv else (-1, '', 'missing')
            if qtype == 'AAAA':
                return 9, 'example.test. 300 IN AAAA 2001:db8::8', 'no servers could be reached'
            if qtype == 'MX':
                return 0, '', 'communications error: timed out'
            return 0, ';; status: NOERROR', ''

        self.assertEqual(mod.answer_ips('Server: r\nAddress: 192.0.2.99\nName: x\nAddress: 104.32.1.2',
                                        'nslookup', 'A'), ['104.32.1.2'])
        self.assertEqual(mod.answer_ips(dig_answer, 'dig', 'A'), ['104.16.1.2', '104.32.1.2', '192.0.2.53'])
        for ip, expected in [('104.15.255.255', None), ('104.16.0.0', 'Cloudflare'),
                             ('104.27.255.255', 'Cloudflare'), ('104.28.0.0', None), ('104.32.0.0', None)]:
            self.assertEqual(mod.cdn_hint(ip), expected)
        with mock.patch.object(mod, 'run_command', side_effect=command) as commands, mock.patch.object(
            mod, 'query_ip_info', return_value=None
        ), mock.patch.object(mod, 'get_local_server_ips', return_value=['192.0.2.53', '2001:db8::8']) as local:
            out = invoke(mod, '--domain', 'example.test', '--resolvers', '192.0.2.53,192.0.2.54',
                         '--check-local-ip')
        local.assert_called_once_with()
        self.assertTrue(any(call[0][0][0] == 'nslookup' for call in commands.call_args_list))
        findings, evidence = out.split('Detalles forenses y evidencia', 1)
        self.assertIn('IRIS SOC Abuse Sync\nFuente o herramienta', findings)
        self.assertIn('Título/resumen de consulta\nexample.test', findings)
        self.assertIn('A: 104.16.1.2, 104.32.1.2, 192.0.2.53', findings)
        self.assertIn('AAAA: sin respuesta válida', findings)
        self.assertIn('Coincidencias locales: 192.0.2.53', findings)
        self.assertIn('rangos CDN: Cloudflare', findings)
        self.assertIn('MX vía 192.0.2.53: consulta fallida (código 0', findings)
        self.assertIn('Código de salida: 9', evidence)
        self.assertIn('stderr\nno servers could be reached', evidence)

    def test_09_socket_commands_processes_memory_and_failure_states(self):
        mod = investigator(8)
        outbound = 'ESTAB 0 0 192.0.2.1:40000 198.51.100.7:25'
        inbound = 'ESTAB 0 0 192.0.2.1:25 198.51.100.8:41000'
        process = 'root 42 90 1 1 1 ? S 00:00 1:00 /usr/bin/xmrig --password=synthetic-miner\n'
        process += 'root 44 10 1 1 1 ? S 00:00 1:00 /usr/bin/mysql -psynthetic-sql\n'

        def command(argv, timeout=8):
            if argv == ['ss', '-tanp']:
                return 0, '\n'.join([outbound, inbound, 'LISTEN 0 128 0.0.0.0:25 0.0.0.0:*']), ''
            if argv == ['ss', '-lunp']:
                return 0, 'State Recv-Q Send-Q Local Remote\n', ''
            if argv == ['free', '-k']:
                return 0, 'Mem: 1000 650 25 0 325 100\n', ''
            if argv == ['df', '-P', '-h']:
                return 0, '/dev/test 100G 90G 10G 90% /fixture\n', ''
            if argv == ['df', '-P', '-i']:
                return 1, '/dev/test 100 100 0 100% /failed\n', 'df unavailable'
            if argv[0] == 'ps':
                return 0, 'USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND\n' + process, ''
            if argv[0] == 'systemctl':
                return (0, 'active', '') if argv[-1] == 'exim' else (1, 'inactive', 'bus unavailable')
            if argv == ['exim', '-bpc']:
                return 1, '900\n', 'queue unavailable'
            self.fail('Comando inesperado: %r' % argv)

        with mock.patch.object(mod, 'is_windows', return_value=False), mock.patch.object(mod, 'run_cmd', side_effect=command):
            off = invoke(mod, '--server', 'cpanel')
            on = invoke(mod, '--server', 'cpanel', '--check-miners')
        self.assertIn('Procesos con indicadores: 0 | Detección de mineros: desactivada', off)
        self.assertIn('Procesos con indicadores: 1 | Detección de mineros: activada', on)
        self.assertIn('Sockets en escucha: 1 | Conexiones con puerto remoto 25: 1', on)
        self.assertIn(outbound, on)
        self.assertNotIn(inbound, on)
        self.assertIn('Memoria disponible: 10.0%', on)
        self.assertIn('igual o inferior al 10%', on)
        self.assertIn('Disco: 90% utilizado en /fixture', on)
        self.assertIn('Comprobación incompleta: df -P -i: código 1', on)
        self.assertIn('httpd: DESCONOCIDO (código 1)', on)
        self.assertIn('exim: active', on)
        for unexpected in ('synthetic-miner', 'synthetic-sql', 'Inodos: 100% utilizado', 'Correos en cola Exim: 900'):
            self.assertNotIn(unexpected, on)
        self.assertIn('-p[REDACTED]', on)

        evidence, errors = [], []
        netstat = 'tcp 0 0 192.0.2.1:40000 198.51.100.7:25 ESTABLISHED\n'
        with mock.patch.object(mod, 'is_windows', return_value=False), mock.patch.object(
            mod, 'run_cmd', side_effect=[(127, '', 'ss unavailable'), (0, netstat, ''), (0, '', '')]
        ) as commands:
            listeners, smtp, peers = mod.get_network_exposure(evidence, errors)
        self.assertEqual([call[0][0][0] for call in commands.call_args_list], ['ss', 'netstat', 'netstat'])
        self.assertEqual((listeners, smtp, peers['198.51.100.7']), ([], [netstat.strip()], 1))
        self.assertEqual(errors, [])
        with mock.patch.object(mod, 'is_windows', return_value=True), mock.patch.object(
            mod, 'run_cmd', return_value=(5, 'STATE : 1 STOPPED', 'access denied')
        ):
            states = mod.check_essential_services('windows', [])
        self.assertEqual(set(states.values()), {'DESCONOCIDO (código 5)'})

    def test_07_cross_source_timeline_and_exact_ip(self):
        mod = investigator(6)
        stamp = self.local.strftime('%Y-%m-%d %H:%M:%S')
        exim = '%s msg <= sender@example.test H=(mx) [198.51.100.7] P=esmtpa\n' % stamp
        clf = self.utc.strftime('%d/%b/%Y:%H:%M:%S +0000')
        web = access(clf, '/fixture.php?token=synthetic-timeline', peer='198.51.100.7')
        excluded = access(clf, '/wrong.php', peer='198.51.100.70')
        paths = {'/var/log/exim_mainlog': self.log('exim.gz', exim),
                 '/var/log/apache2/access.log': self.log('web.bz2', web + excluded)}
        with mock.patch.object(mod, 'log_paths', side_effect=lambda paths_in, *_args, **_kwargs:
                               [paths[paths_in[0]]] if paths_in and paths_in[0] in paths else []):
            out = invoke(mod, '--server', 'generic', '--ip', '198.51.100.7', '--time', stamp)
        self.assertIn('msg <= sender@example.test', out)
        self.assertIn('/fixture.php', out)
        self.assertNotIn('/wrong.php', out)
        self.assertNotIn('synthetic-timeline', out)

    def test_large_logs_peak_memory(self):
        count = 5200
        mail = self.local.strftime('%Y-%m-%d %H:%M:%S') + ' message <= sender@example.test P=local U=fixture\n'
        web = access(self.utc.strftime('%d/%b/%Y:%H:%M:%S +0000'), '/fixture.php')
        panel = '[%s] info [cpaneld] 198.51.100.7 - cliente "/login/?path=form" LOGIN SUCCESS\n' % self.stamp
        dns = access(self.stamp, '/execute/DNS/fetchzone_records?domain=example.test')
        empty = self.log('empty', '')
        paths = [self.log('exim.gz', mail * count), self.log('web.gz', web * count),
                 self.log('login_log.gz', panel * count), self.log('access_log.gz', dns * count)]
        cases = (
            ('01', lambda: invoke(investigator(0), '--server', 'cpanel', '--exim-log', paths[0],
                                  '--mail-log', empty, '--cpanel-access-log', empty),
             r'Exim: 1 envíos salientes'),
            ('02', lambda: invoke(investigator(1), '--server', 'generic', '--log-path', paths[1], '--days', '1'),
             r'Peticiones en rango: 5200; coincidencias: 5200;'),
            ('04', lambda: self.account({'login_log': [paths[2]]}),
             r'Logins Exitosos a Panel:\s+5200\b'),
            ('10', lambda: self.subdomains([paths[3]], empty, '--days', '0', '--limit', '1'),
             r'Consultas de solo lectura \(QUERY\):\s+1\b'),
        )
        for module, run, expected in cases:
            with self.subTest(module=module):
                # Memoria Python del análisis completo, con margen para diferencias entre intérpretes.
                tracemalloc.start()
                try:
                    out = run()
                    _, peak = tracemalloc.get_traced_memory()
                finally:
                    tracemalloc.stop()
                self.assertRegex(out, expected)
                self.assertLess(peak, 12 * 1024 * 1024, 'Pico de memoria: %d bytes' % peak)


class TestLaunchersAndBoundaries(LogFixtures):
    def test_runner_routes_all_modules_and_preserves_quoted_arguments(self):
        mod = investigator(10)
        self.assertEqual([entry[2] for entry in mod.TOOLS], SCRIPTS[:10])
        choices = iter(['bad', '', '1', '3', '--output "with spaces.txt"', '', '00'])
        child = self.log(SCRIPTS[0], '')
        prompts = []

        def reply(prompt):
            prompts.append(prompt)
            return next(choices)

        with mock.patch.object(mod, 'SCRIPT_DIR', self.tmp), mock.patch.object(
            mod, 'input', side_effect=reply, create=True
        ), mock.patch.object(mod.subprocess, 'call', return_value=7) as command, mock.patch.object(
            mod.urllib_request, 'urlopen'
        ) as download:
            out = invoke(mod)
        download.assert_not_called()
        command.assert_called_once_with([sys.executable, child, '--output', 'with spaces.txt'])
        self.assertTrue(any('Opción no reconocida' in prompt for prompt in prompts))
        self.assertIn('código de salida: 7', out)

    def test_runner_download_failure_removes_temporary_file(self):
        mod = investigator(10)
        path = os.path.join(self.tmp, 'download.py')
        fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
        with mock.patch.object(mod, 'SCRIPT_DIR', self.tmp), mock.patch.object(
            mod.tempfile, 'mkstemp', return_value=(fd, path)
        ), mock.patch.object(mod.urllib_request, 'urlopen', side_effect=OSError('offline')), mock.patch.object(
            mod.subprocess, 'call', side_effect=[1, 2]
        ) as calls, redirect_stdout(io.StringIO()):
            self.assertIsNone(mod.ensure_script_available(SCRIPTS[0]))
        self.assertEqual([call[0][0][0] for call in calls.call_args_list], ['wget', 'curl'])
        self.assertFalse(os.path.exists(path))

    def test_run_sh_aliases_errors_exit_code_and_cleanup(self):
        bash = shutil.which('bash')
        script = os.path.join(INV_DIR, 'run.sh')
        os.symlink(sys.executable, os.path.join(self.tmp, 'python3'))
        for name in ('mktemp', 'rm'):
            os.symlink(shutil.which(name), os.path.join(self.tmp, name))
        wget = self.log('wget', '#!' + sys.executable + '\n'
                        'import os, sys\n'
                        'with open(os.environ["FIXTURE_TRACE"], "w") as stream:\n'
                        '    stream.write(sys.argv[2] + "\\n" + sys.argv[3].rsplit("/", 1)[-1])\n'
                        'mode = os.environ["FIXTURE_MODE"]\n'
                        'if mode == "ok":\n'
                        '    with open(sys.argv[2], "w") as stream:\n'
                        '        stream.write("import sys\\nprint(sys.argv[1:])\\nsys.exit(7)\\n")\n'
                        'sys.exit(1 if mode == "error" else 0)\n')
        os.chmod(wget, 0o700)
        trace = os.path.join(self.tmp, 'trace')
        env = dict(os.environ, PATH=self.tmp, FIXTURE_TRACE=trace)

        def run(args, mode):
            return subprocess.run([bash, script] + args, env=dict(env, FIXTURE_MODE=mode),
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)

        unknown = run(['unknown'], 'error')
        self.assertEqual(unknown.returncode, 2)
        self.assertFalse(os.path.exists(trace))
        aliases = ['mail', 'web', 'malware', 'access', 'evidence', 'dns',
                   'correlator', 'windows', 'health', 'subdomains']
        for args, filename in [([alias, '--output', 'with spaces'], filename)
                               for alias, filename in zip(aliases, SCRIPTS)] + [([], SCRIPTS[-1])]:
            with self.subTest(args=args):
                result = run(args, 'ok')
                self.assertEqual(result.returncode, 7, result.stderr)
                self.assertIn(repr(args[1:]).encode(), result.stdout)
                with open(trace) as stream:
                    temporary, downloaded = stream.read().splitlines()
                self.assertEqual(downloaded, filename)
                self.assertFalse(os.path.exists(temporary))
        for mode, diagnostic in [('error', b'Error descargando'), ('empty', 'está vacío'.encode())]:
            result = run(['dns'], mode)
            self.assertEqual(result.returncode, 1)
            self.assertIn(diagnostic, result.stderr)
            with open(trace) as stream:
                self.assertFalse(os.path.exists(stream.readline().strip()))

    def test_cli_rejects_bad_inputs(self):
        cases = [
            (0, ['--server', 'cpanel', '--exim-log', os.path.join(self.tmp, 'missing')], 1, 'Exim'),
            (1, ['--status', '999'], 2, '--status requiere'),
            (2, ['--path', os.path.join(self.tmp, 'missing'), '--no-check-persistence'], 2, 'existe'),
            (4, ['--ip', '999.1.1.1'], 2, 'IP'),
            (5, ['--domain', 'bad/domain'], 2, 'Dominio inválido'),
            (6, ['--ip', '999.1.1.1'], 2, 'IP inválida'),
            (7, ['--mode', 'offline', '--iis-dir', self.tmp, '--status', 'bad'], 2, '--status'),
            (8, ['--max-log-lines', '-1'], 2, 'no negativo'),
        ]
        for index, args, code, diagnostic in cases:
            with self.subTest(script=SCRIPTS[index]):
                rc, _, err = run_script(SCRIPTS[index], args)
                self.assertEqual(rc, code, err)
                self.assertIn(diagnostic, err)

    def test_public_mirror_matches_source(self):
        mirror = os.path.join(os.path.dirname(REPO_ROOT), 'caap1234.github.io', 'tools', 'scripts')
        if not os.path.isdir(mirror):
            self.skipTest('El checkout hermano de caap1234.github.io no está presente')
        for name in SCRIPTS:
            with self.subTest(script=name):
                with open(os.path.join(INV_DIR, name), 'rb') as source, open(
                    os.path.join(mirror, name), 'rb'
                ) as published:
                    self.assertTrue(source.read() == published.read(), 'Copia pública desincronizada: ' + name)


class TestProductionRegressions(unittest.TestCase):
    def test_04_possessed_zero_session_token_redaction_and_da_v2(self):
        sys.path.insert(0, INV_DIR)
        try:
            mod = __import__('04_account_access_investigator')
        finally:
            sys.path.pop(0)

        # possessed=0 NO debe marcar suplantación
        mechs = mod.classify_cpanel_auth_mechanism(
            'whostmgrd', '', 'NEW root:FAKE_SESS_TOKEN_123456 address=198.51.100.58,app=whostmgrd,creator=root,method=handle_form_login,path=form,possessed=0'
        )
        self.assertNotIn('possessed/suplantación', mechs)
        self.assertIn('form (path=form)', mechs)

        # Token de session_log debe redactarse
        red = mod.redact_sensitive('[2026-12-01 09:49:02 -0600] info [whostmgrd] 198.51.100.58 NEW root:FAKE_SESS_TOKEN_123456 address=198.51.100.58')
        self.assertNotIn('FAKE_SESS_TOKEN_123456', red)
        self.assertIn('NEW root:[REDACTED]', red)

        # DirectAdmin 1.668 login.log v2 regex
        m_da = mod.DA_LOGIN_V2_REGEX.match("2026:12:02-17:04:27: '198.51.100.58' successful login to 'testacct' via 'admin'")
        self.assertIsNotNone(m_da)
        self.assertEqual(m_da.groups()[:5], ('2026:12:02-17:04:27', '198.51.100.58', 'successful', 'testacct', 'admin'))

    def test_10_zone_file_shows_records_without_search_and_dedups(self):
        sys.path.insert(0, INV_DIR)
        try:
            mod = __import__('10_dns_subdomain_changes_investigator')
        finally:
            sys.path.pop(0)

        tmp = tempfile.mkdtemp(prefix='test_zone_')
        try:
            zone_file = os.path.join(tmp, 'ejemplo.com.db')
            with open(zone_file, 'w') as fh:
                fh.write('; zone file\n$TTL 14400\n@ 86400 IN SOA ns1.ejemplo.com. root.ejemplo.com. (\n 2026120301 ; Serial\n)\n')
                fh.write('ejemplo.com. 14400 IN A 192.0.2.10\n')
                fh.write('sub1 14400 IN A 192.0.2.20\n')
            orig_isfile = mod.os.path.isfile
            def fake_isfile(p):
                if p == '/var/named/ejemplo.com.db':
                    return True
                return orig_isfile(p)
            orig_open = mod.io.open
            def fake_open(p, *a, **kw):
                if p == '/var/named/ejemplo.com.db':
                    return orig_open(zone_file, *a, **kw)
                return orig_open(p, *a, **kw)
            orig_stat = mod.os.stat
            def fake_stat(p):
                if p == '/var/named/ejemplo.com.db':
                    return orig_stat(zone_file)
                return orig_stat(p)
            mod.os.path.isfile = fake_isfile
            mod.io.open = fake_open
            mod.os.stat = fake_stat
            try:
                info = mod.inspect_physical_zone_file('ejemplo.com', target_search=None)
                self.assertTrue(info['file_exists'])
                self.assertTrue(any('192.0.2.10' in r for r in info['records']))
            finally:
                mod.os.path.isfile = orig_isfile
                mod.io.open = orig_open
                mod.os.stat = orig_stat
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_10_airespac_mass_edit_and_savezone_correlation(self):
        sys.path.insert(0, INV_DIR)
        try:
            mod = __import__('10_dns_subdomain_changes_investigator')
        finally:
            sys.path.pop(0)

        tmp = tempfile.mkdtemp(prefix='inv10_reg_')
        try:
            access_path = os.path.join(tmp, 'access_log')
            dnsadmin_path = os.path.join(tmp, 'dnsadmin_log')
            userdomains_path = os.path.join(tmp, 'userdomains')

            with open(userdomains_path, 'w') as fh:
                fh.write('saxkarenmiranda.com: airespac\n')

            with open(access_path, 'w') as fh:
                fh.write(
                    '127.0.0.1 - airespac [12/08/2026:00:44:33 -0000] '
                    '"POST /cpsess4934750097/execute/DNS/mass_edit_zone HTTP/1.1" 200 0 '
                    '"https://airespacio.com:2083/" "Mozilla/5.0" "s" "X-Forwarded-For: 179.6.103.221" 2083\n'
                )
                fh.write(
                    '127.0.0.1 - airespac [12/08/2026:00:44:30 -0000] '
                    '"POST /cpsess4934750097/execute/DNS/parse_zone HTTP/1.1" 200 0 '
                    '"https://airespacio.com:2083/" "Mozilla/5.0" "s" "X-Forwarded-For: 179.6.103.221" 2083\n'
                )

            zdata1 = (
                '$TTL 14400\n'
                '@ 86400 IN SOA ns1.example.com. root.example.com. (\n'
                '  2026120701\n  3600\n  1800\n  1209600\n  86400 )\n'
                'saxkarenmiranda.com. 14400 IN A 74.207.224.40\n'
            )
            zdata2 = zdata1 + 'telsurenlinea\t14400\tIN\tA\t74.207.224.40\n'
            from urllib.parse import quote as uq
            with open(dnsadmin_path, 'w') as fh:
                fh.write(
                    '[2026-12-07 18:40:00 -0600] info [dnsadmin] SAVEZONE '
                    'zone=saxkarenmiranda.com&zonedata=%s 1: OK\n' % uq(zdata1)
                )
                # Dos réplicas cluster en el mismo instante
                line2 = (
                    '[2026-12-07 18:44:33 -0600] info [dnsadmin] SAVEZONE '
                    'zone=saxkarenmiranda.com&zonedata=%s 1: OK\n' % uq(zdata2)
                )
                fh.write(line2)
                fh.write(line2.replace('18:44:33', '18:44:34'))

            orig_get_logs = mod.get_log_files
            orig_load_ud = mod.load_userdomains_map
            orig_argv = list(sys.argv)
            buf = io.StringIO()
            orig_stdout = sys.stdout
            try:
                def fake_get_logs(include_archive=True, since_dt=None, patterns=('access_log*', 'dnsadmin_log*'), include_da=True):
                    if 'session_log*' in patterns:
                        return []
                    return [access_path, dnsadmin_path]
                mod.get_log_files = fake_get_logs
                mod.load_userdomains_map = lambda path='/etc/userdomains': orig_load_ud(userdomains_path)
                sys.argv = ['10_dns_subdomain_changes_investigator.py', '--domain', 'telsurenlinea.saxkarenmiranda.com', '--days', '0', '--no-geo']
                sys.stdout = buf
                mod.main()
            finally:
                mod.get_log_files = orig_get_logs
                mod.load_userdomains_map = orig_load_ud
                sys.argv = orig_argv
                sys.stdout = orig_stdout

            out = buf.getvalue()
            self.assertIn('airespac', out)
            self.assertIn('179.6.103.221', out)
            self.assertIn('saxkarenmiranda.com', out)
            self.assertIn('telsurenlinea.saxkarenmiranda.com', out)
            self.assertIn('74.207.224.40', out)
            self.assertIn('Correlación ALTA', out)
            self.assertIn('cluster_replicas=2', out)
            self.assertIn('+telsurenlinea.saxkarenmiranda.com (14400 A -> 74.207.224.40)', out)
            self.assertNotIn('cpsess4934750097', out)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_04_proxy_column_and_06_cdn_range_and_records(self):
        sys.path.insert(0, INV_DIR)
        try:
            mod04 = __import__('04_account_access_investigator')
            mod06 = __import__('06_dns_domain_investigator')
        finally:
            sys.path.pop(0)

        # 04: debe aceptar "IP proxy usuario" además de "IP - usuario"
        m = mod04.CPANEL_ACCESS_REGEX.match(
            '127.0.0.1 10.0.0.5 cliente1 [12/08/2026:00:44:33 -0000] "GET /cpsess123/execute/DNS/parse_zone HTTP/1.1" 200 0 "-" "UA" "s" "-" 2083'
        )
        self.assertIsNotNone(m)
        self.assertEqual(m.group(2), '10.0.0.5')
        self.assertEqual(m.group(3), 'cliente1')

        # 06: 104.28.0.1 NO debe atribuirse a Cloudflare (solo 104.16.0.0/13 y 104.24.0.0/14)
        self.assertIsNone(mod06.cdn_hint('104.28.0.1'))
        self.assertEqual(mod06.cdn_hint('104.16.1.1'), 'Cloudflare')
        self.assertEqual(mod06.cdn_hint('104.24.1.1'), 'Cloudflare')
        # 06: parseo de NS, MX, TXT, SOA
        dig_out = (
            'ejemplo.com. 300 IN NS ns1.ejemplo.com.\n'
            'ejemplo.com. 300 IN MX 10 mail.ejemplo.com.\n'
            'ejemplo.com. 300 IN TXT "v=spf1 mx -all"\n'
            'ejemplo.com. 300 IN SOA ns1.ejemplo.com. admin.ejemplo.com. 2026120701 3600 1800 1209600 86400\n'
        )
        self.assertEqual(mod06.answer_records(dig_out, 'dig', 'NS'), ['ns1.ejemplo.com.'])
        self.assertEqual(mod06.answer_records(dig_out, 'dig', 'MX'), ['10 mail.ejemplo.com.'])
        self.assertEqual(mod06.answer_records(dig_out, 'dig', 'TXT'), ['"v=spf1 mx -all"'])
        self.assertEqual(len(mod06.answer_records(dig_out, 'dig', 'SOA')), 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
