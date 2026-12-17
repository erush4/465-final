"""Resource-admission regressions, using temporary storage and no network."""
import hashlib
import tempfile
import time
import unittest
from unittest.mock import patch

from backend.server import DUMMY_HASH, create_app, database

HEADERS = {'Origin': 'http://localhost:3000', 'X-Margin-Request': '1'}


class ResourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = self.temp.name + '/dos.db'
        self.app = create_app({'TESTING': True, 'DATABASE_PATH': self.path})
        self.client = self.app.test_client()
        self.token = 'a' * 43
        with database(self.path) as db:
            db.execute('INSERT INTO users(username,password_hash,email) VALUES (?,?,?)',
                       ('owner', DUMMY_HASH, 'owner@example.com'))
            db.execute('INSERT INTO email_tokens VALUES (?,1,?,?)',
                       (hashlib.sha256(self.token.encode()).hexdigest(), 'reset', int(time.time()) + 3600))

    def post(self, route, data):
        return self.client.post('/api/auth/' + route, json=data, headers=HEADERS)

    def record_attempts(self, scope, identity, count, created):
        key = hashlib.sha256(identity.encode()).hexdigest()
        with database(self.path) as db:
            db.executemany('INSERT INTO auth_limits VALUES (?,?,?)', [(scope, key, created)] * count)

    def test_login_uses_short_shared_window_with_room_for_another_source(self):
        now = int(time.time())
        self.record_attempts('login-source:global', 'all', 1000, now - 60)
        self.record_attempts('login-source:global', 'all', 19, now)
        self.record_attempts('login-source:ip', '127.0.0.1', 15, now)
        credentials = {'username': 'owner', 'password': 'unused timing equalization password'}

        def sign_in(source):
            with patch('backend.accounts.time.time', return_value=now):
                return self.app.test_client().post('/api/auth/login', json=credentials, headers=HEADERS,
                                                   environ_overrides={'REMOTE_ADDR': source})

        self.assertEqual(sign_in('127.0.0.1').status_code, 429)
        self.assertEqual(sign_in('192.0.2.1').status_code, 200)
        busy = sign_in('192.0.2.2')
        self.assertEqual(busy.status_code, 429)
        self.assertEqual(busy.headers['Retry-After'], '18')
        now += 18
        self.assertEqual(sign_in('192.0.2.2').status_code, 200)

    def test_reset_email_quota_recovers_without_distinguishing_account_existence(self):
        now = int(time.time())
        with database(self.path) as db:
            db.execute('DELETE FROM email_tokens')
        self.record_attempts('email:reset:global', 'all', 990, now - 60)
        self.record_attempts('email:reset:global', 'all', 9, now)
        self.record_attempts('email:reset:ip', '127.0.0.1', 8, now)
        self.record_attempts('email:reset:ip', '192.0.2.3', 20, now - 60)

        def request_reset(email, source='192.0.2.1'):
            with patch('backend.accounts.time.time', return_value=now):
                return self.app.test_client().post('/api/auth/forgot-password', json={'email': email},
                                                   headers=HEADERS, environ_overrides={'REMOTE_ADDR': source})

        self.assertEqual(request_reset('owner@example.com', '127.0.0.1').status_code, 429)
        self.assertEqual(request_reset('nobody@example.com').status_code, 202)
        blocked = request_reset('owner@example.com')
        self.assertEqual((blocked.status_code, blocked.headers['Retry-After']), (429, '36'))
        self.assertEqual(request_reset('nobody@example.com').status_code, 429)
        now += 36
        self.assertEqual(request_reset('owner@example.com', '192.0.2.3').status_code, 429)
        known = request_reset('owner@example.com')
        unknown = request_reset('other@example.com')
        self.assertEqual(known.status_code, 202)
        self.assertEqual((unknown.status_code, unknown.json), (202, known.json))
        with database(self.path) as db:
            self.assertEqual(db.execute('SELECT recipient FROM mail_outbox').fetchone()[0], 'owner@example.com')

    def test_valid_links_can_use_reserved_capacity_at_both_limits(self):
        now = int(time.time())
        verify_token = 'v' * 43
        with database(self.path) as db:
            db.execute('INSERT INTO users(username,password_hash,email,email_verified,pending_expires) VALUES (?,?,?,0,?)',
                       ('pending', '!pending:unusable', 'pending@example.com', now + 3600))
            db.execute('INSERT INTO email_tokens VALUES (?,2,?,?)',
                       (hashlib.sha256(verify_token.encode()).hexdigest(), 'verify', now + 3600))

        for purpose, route, token in (('reset', 'reset-password', self.token),
                                      ('verify', 'verify-email', verify_token)):
            with self.subTest(purpose=purpose):
                self.record_attempts('consume:' + purpose + ':global', 'all', 900, now)
                self.record_attempts('consume:' + purpose + ':ip', '127.0.0.1', 50, now)
                self.assertEqual(self.post(route, {'token': 'b' * 43, 'password': 'long test password'}).status_code, 429)
                self.assertEqual(self.post(route, {'token': token, 'password': 'short'}).status_code, 429)
                self.assertEqual(self.post(route, {'token': token, 'password': 'long test password'}).status_code, 200)

    def test_password_policy_errors_preserve_link_attempts_but_charge_public_limits(self):
        with patch('backend.accounts.password_hash', side_effect=AssertionError('Hash invoked')):
            for password in ('short', '', 'a' * 129, '\ud800' * 12, None, False):
                response = self.post('reset-password', {'token': self.token, 'password': password})
                self.assertEqual(response.status_code, 400)
        with database(self.path) as db:
            attempts = db.execute('SELECT scope, COUNT(*) FROM auth_limits GROUP BY scope').fetchall()
            self.assertEqual(dict(attempts), {'consume:reset:global': 6, 'consume:reset:ip': 6})
        response = self.post('reset-password', {'token': self.token, 'password': 'long test password'})
        self.assertEqual(response.status_code, 200)

    def test_eligible_recovery_links_still_respect_the_full_quotas(self):
        now = int(time.time())
        digest = hashlib.sha256(self.token.encode()).hexdigest()
        for label, key, maximum in (('identity', digest, 5), ('ip', '127.0.0.1', 60), ('global', 'all', 1000)):
            with self.subTest(quota=label), patch('backend.accounts.password_hash', side_effect=AssertionError('Hash invoked')):
                with database(self.path) as db:
                    db.execute('DELETE FROM auth_limits')
                self.record_attempts('consume:reset:' + label, key, maximum, now)
                response = self.post('reset-password', {'token': self.token, 'password': 'long test password'})
                self.assertEqual(response.status_code, 429)

    def test_unknown_expired_and_wrong_purpose_tokens_never_hash_passwords(self):
        with patch('backend.accounts.password_hash', side_effect=AssertionError('Expensive hash invoked')):
            for route in ('verify-email', 'reset-password'):
                self.assertEqual(self.post(route, {'token': 'b' * 43, 'password': 'long test password'}).status_code, 400)
            self.assertEqual(self.post('verify-email', {'token': self.token, 'password': 'long test password'}).status_code, 400)
            with database(self.path) as db:
                db.execute('UPDATE email_tokens SET expires=0')
            self.assertEqual(self.post('reset-password', {'token': self.token, 'password': 'long test password'}).status_code, 400)

    def test_redemption_rechecks_authorization_after_hashing_without_holding_write_lock(self):
        def concurrent_revoke(_password):
            with database(self.path) as db:
                db.execute('DELETE FROM email_tokens')
            return 'unused replacement'
        with patch('backend.accounts.password_hash', side_effect=concurrent_revoke):
            self.assertEqual(self.post('reset-password', {
                'token': self.token, 'password': 'long test password'}).status_code, 400)
        with database(self.path) as db:
            self.assertEqual(db.execute('SELECT password_hash FROM users').fetchone()[0], DUMMY_HASH)

    def test_exhausted_quota_can_be_rejected_while_another_writer_holds_database(self):
        for _ in range(3):
            self.assertEqual(self.post('forgot-password', {'email': 'unknown@example.com'}).status_code, 202)
        with database(self.path) as writer:
            writer.execute('BEGIN IMMEDIATE')
            response = self.post('forgot-password', {'email': 'unknown@example.com'})
        self.assertEqual(response.status_code, 429)

    def test_invalid_unicode_is_rejected_before_hashing(self):
        with patch('backend.server.check_password_hash', side_effect=AssertionError('Hash invoked')):
            for username, password in (('\ud800', 'password'), ('owner', '\ud800')):
                self.assertEqual(self.post('login', dict(username=username, password=password)).status_code, 400)

    def test_signup_does_not_hash_a_throwaway_password(self):
        with patch('backend.accounts.password_hash', side_effect=AssertionError('Hash invoked')):
            self.assertEqual(self.post('signup', {'username': 'new-owner', 'email': 'new@example.com'}).status_code, 202)

    def test_pending_password_marker_never_authenticates_even_if_operator_verifies_email(self):
        with database(self.path) as db:
            db.execute("UPDATE users SET password_hash='!pending:unusable'")
        self.assertEqual(self.post('login', {
            'username': 'owner', 'password': 'unused timing equalization password'}).status_code, 401)


class ProxyAdmissionTests(unittest.TestCase):
    def test_slow_upstream_does_not_use_every_frontend_thread_and_slots_are_released(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier, Event
        from frontend.server import create_app as frontend_app

        entered, release = Barrier(3), Event()

        def slow_upstream(*_args, **_kwargs):
            entered.wait(timeout=3)
            release.wait(timeout=3)
            raise OSError('simulated upstream outage')

        with patch('frontend.server.urllib.request.build_opener') as factory:
            factory.return_value.open.side_effect = slow_upstream
            app = frontend_app({'TESTING': True})
            with ThreadPoolExecutor(max_workers=2) as pool:
                pending = [pool.submit(lambda: app.test_client().get('/api/health').status_code)
                           for _ in range(2)]
                try:
                    entered.wait(timeout=3)
                    busy = app.test_client().get('/api/health')
                    self.assertEqual(busy.status_code, 503)
                    self.assertEqual(busy.headers['Retry-After'], '1')
                    page = app.test_client().get('/')
                    self.assertEqual(page.status_code, 200)
                    page.close()
                finally:
                    release.set()
                self.assertEqual([future.result(timeout=4) for future in pending], [502, 502])
            factory.return_value.open.side_effect = OSError('still unavailable')
            self.assertEqual(app.test_client().get('/api/health').status_code, 502)
