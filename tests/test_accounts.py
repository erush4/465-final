"""Lifecycle and privilege boundary regression tests. No network or real mail."""
import hashlib
import re
import smtplib
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
import os
from backend.manage import main

from backend.mail import deliver, normalize_email, process_one
from backend.server import create_app, database, password_hash

HEADERS = {'Origin': 'http://localhost:3000', 'X-Margin-Request': '1'}
PASSWORD = 'long account test password'


class AccountTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hashed = password_hash(PASSWORD)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = self.temp.name + '/books.db'
        self.app = create_app({'TESTING': True, 'DATABASE_PATH': self.path})
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp.cleanup()

    def db(self):
        return database(self.path)

    def post(self, path, data, client=None, headers=None):
        return (client or self.client).post('/api/' + path, json=data, headers=headers or HEADERS)

    def signup(self, username='alice', email='alice@example.com'):
        return self.post('auth/signup', {'username': username, 'email': email, 'password': PASSWORD, 'is_admin': True, 'email_verified': True})

    def token(self, purpose='verify'):
        with self.db() as db:
            body = db.execute('SELECT body FROM mail_outbox WHERE purpose=? ORDER BY id DESC LIMIT 1', (purpose,)).fetchone()[0]
        return re.search(r'#' + purpose + r'=([A-Za-z0-9_-]+)', body)[1]

    def verify(self):
        return self.post('auth/verify-email', {'token': self.token(), 'password': PASSWORD})

    def login(self, username='alice', password=PASSWORD, client=None):
        return self.post('auth/login', {'username': username, 'password': password}, client)

    def admin(self):
        with self.db() as db:
            db.execute('INSERT INTO users(username,email,password_hash,is_admin) VALUES (?,?,?,1)', ('admin', 'admin@example.com', self.hashed))
        response = self.login('admin')
        self.assertEqual(response.status_code, 200)
        return dict(HEADERS, **{'X-CSRF-Token': response.json['csrf']})

    def user_id(self, username='alice'):
        with self.db() as db:
            return db.execute('SELECT id FROM users WHERE username=?', (username,)).fetchone()[0]

    def test_signup_verification_single_use_no_privilege_escalation(self):
        self.assertEqual(self.signup().status_code, 202)
        self.assertEqual(self.login().status_code, 401)
        token = self.token()
        with self.db() as db:
            row = db.execute('SELECT * FROM users').fetchone()
            self.assertEqual(row['is_admin'], 0)
            self.assertEqual(row['email_verified'], 0)
            self.assertNotEqual(row['password_hash'], PASSWORD)
            stored = db.execute('SELECT token_hash FROM email_tokens').fetchone()[0]
            self.assertEqual(stored, hashlib.sha256(token.encode()).hexdigest())
        self.assertEqual(self.post('auth/verify-email', {'token': token, 'password': PASSWORD}).status_code, 200)
        self.assertEqual(self.post('auth/verify-email', {'token': token, 'password': PASSWORD}).status_code, 400)
        self.assertEqual(self.login().status_code, 200)

    def test_duplicate_signup_does_not_replace_password_or_send_email(self):
        self.signup()
        token = self.token()
        response = self.post('auth/signup', {'username': 'alice', 'email': 'other@example.com', 'password': 'attacker replacement password'})
        self.assertEqual(response.status_code, 202)
        self.assertEqual(self.token(), token)
        with self.db() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM users').fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM mail_outbox').fetchone()[0], 1)
        self.verify()
        self.assertEqual(self.login().status_code, 200)

    def test_resend_preserves_outstanding_token_and_delivery(self):
        self.signup()
        old = self.token()
        self.assertEqual(self.post('auth/resend-verification', {'email': 'alice@example.com'}).status_code, 202)
        self.assertEqual(old, self.token())
        with self.db() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM mail_outbox').fetchone()[0], 1)
        self.assertEqual(self.post('auth/verify-email', {'token': old, 'password': PASSWORD}).status_code, 200)

    def test_reset_expires_revokes_sessions_and_notifies(self):
        self.signup(); self.verify()
        response = self.login()
        self.assertEqual(response.status_code, 200)
        self.post('auth/forgot-password', {'email': 'alice@example.com'})
        old = self.token('reset')
        with self.db() as db:
            db.execute('UPDATE email_tokens SET expires=0')
        self.assertEqual(self.post('auth/reset-password', {'token': old, 'password': 'new long account password'}).status_code, 400)
        self.post('auth/forgot-password', {'email': 'alice@example.com'})
        token = self.token('reset')
        self.assertEqual(self.post('auth/verify-email', {'token': token, 'password': PASSWORD}).status_code, 400)
        response = self.post('auth/reset-password', {'token': token, 'password': 'new long account password'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get('/api/auth/me').status_code, 401)
        self.assertEqual(self.post('auth/reset-password', {'token': token, 'password': PASSWORD}).status_code, 400)
        self.assertEqual(self.login().status_code, 401)
        self.assertEqual(self.login(password='new long account password').status_code, 200)
        with self.db() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM mail_outbox WHERE purpose='notice'").fetchone()[0], 1)

    def test_recovery_response_does_not_reveal_existence(self):
        self.signup(); self.verify()
        known = self.post('auth/forgot-password', {'email': 'alice@example.com'})
        unknown = self.post('auth/forgot-password', {'email': 'nobody@example.com'})
        self.assertEqual((known.status_code, known.json), (unknown.status_code, unknown.json))
        self.signup('bob', 'bob@example.com')
        unverified = self.post('auth/forgot-password', {'email': 'bob@example.com'})
        self.assertEqual(unverified.json, known.json)

    def test_bad_input_and_origin(self):
        for email in ('bad', 'test@evil\n.com', 'a..b@example.com', 'a@-example.com'):
            self.assertEqual(self.signup(email=email).status_code, 400)
        self.assertEqual(self.post('auth/signup', []).status_code, 400)
        self.assertEqual(self.post('auth/signup', {'username': 'alice', 'email': 'alice@example.com', 'password': 'short'}).status_code, 400)
        self.assertEqual(self.post('auth/forgot-password', {'email': 'alice@example.com'}, headers={'Origin': 'https://evil.example', 'X-Margin-Request': '1'}).status_code, 403)

    def test_persistent_email_throttle_for_known_and_unknown(self):
        for _ in range(3):
            self.assertEqual(self.post('auth/forgot-password', {'email': 'nobody@example.com'}).status_code, 202)
        other = create_app({'TESTING': True, 'DATABASE_PATH': self.path}).test_client()
        response = self.post('auth/forgot-password', {'email': 'nobody@example.com'}, other)
        self.assertEqual(response.status_code, 429)
        self.assertIn('Retry-After', response.headers)

    def test_concurrent_token_redemption_only_one_succeeds(self):
        self.signup(); token = self.token()
        def redeem(_):
            return self.post('auth/verify-email', {'token': token, 'password': PASSWORD}, self.app.test_client()).status_code
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(redeem, range(2))), [200, 400])

    def test_schema_upgrade_expires_only_pending_accounts_once(self):
        self.signup()
        self.admin()
        with self.db() as db:
            db.execute('ALTER TABLE users DROP COLUMN pending_expires')
            db.execute('PRAGMA user_version=2')
        now = int(time.time())
        with patch('time.time', return_value=now):
            create_app({'TESTING': True, 'DATABASE_PATH': self.path})
        with patch('time.time', return_value=now + 3600):
            create_app({'TESTING': True, 'DATABASE_PATH': self.path})
        with self.db() as db:
            rows = db.execute('SELECT username,pending_expires FROM users ORDER BY username').fetchall()
            self.assertEqual([(r['username'], r['pending_expires']) for r in rows],
                             [('admin', None), ('alice', now + 86400)])
            self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0], 3)

    def test_admin_boundaries_confirmation_self_protection_and_audit(self):
        headers = self.admin()
        self.signup(); self.verify()
        user_id = self.user_id()
        alice = self.app.test_client(); login = self.login(client=alice)
        alice_headers = dict(HEADERS, **{'X-CSRF-Token': login.json['csrf']})
        self.assertEqual(alice.get('/api/admin/users').status_code, 403)
        action = {'action': 'grant-admin', 'password': PASSWORD}
        self.assertEqual(self.post(f'admin/users/{user_id}', action, alice, alice_headers).status_code, 403)
        self.assertEqual(self.post(f'admin/users/{user_id}', {'action': 'grant-admin'}, headers=headers).status_code, 403)
        self.assertEqual(self.post(f'admin/users/{user_id}', {'action': 'grant-admin', 'password': 'wrong'}, headers=headers).status_code, 403)
        self.assertEqual(self.post(f'admin/users/{user_id}', action).status_code, 403)  # missing CSRF
        self.assertEqual(self.post(f'admin/users/{self.user_id("admin")}', {'action': 'disable', 'password': PASSWORD}, headers=headers).status_code, 409)
        self.assertEqual(self.post(f'admin/users/{self.user_id("admin")}', {'action': 'revoke-admin', 'password': PASSWORD}, headers=headers).status_code, 409)
        self.assertEqual(self.post(f'admin/users/{user_id}', action, headers=headers).status_code, 200)
        self.assertEqual(alice.get('/api/auth/me').status_code, 401)
        users = self.client.get('/api/admin/users?q=alice').json
        self.assertEqual(users['total'], 1)
        self.assertNotIn('password_hash', users['users'][0])
        events = self.client.get('/api/admin/audit').json['events']
        self.assertEqual(events[0]['action'], 'grant-admin')
        self.assertEqual(events[0]['actor'], 'admin')

    def test_disabling_revokes_sessions_and_recovery_tokens(self):
        headers = self.admin()
        self.signup(); self.verify()
        alice = self.app.test_client(); self.login(client=alice)
        self.post('auth/forgot-password', {'email': 'alice@example.com'})
        token = self.token('reset')
        response = self.post(f'admin/users/{self.user_id()}', {'action': 'disable', 'password': PASSWORD}, headers=headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(alice.get('/api/auth/me').status_code, 401)
        self.assertEqual(self.login(client=alice).status_code, 401)
        self.assertEqual(self.post('auth/reset-password', {'token': token, 'password': PASSWORD}).status_code, 400)
        self.post(f'admin/users/{self.user_id()}', {'action': 'enable', 'password': PASSWORD}, headers=headers)
        self.assertEqual(self.login(client=alice).status_code, 200)

    def test_cannot_promote_unverified_or_disabled(self):
        headers = self.admin(); self.signup()
        self.assertEqual(self.post(f'admin/users/{self.user_id()}', {'action': 'grant-admin', 'password': PASSWORD}, headers=headers).status_code, 409)

    def test_queue_retry_claim_and_cleanup(self):
        self.signup()
        def fail(*_):
            raise smtplib.SMTPException('sensitive response must not be stored')
        self.assertTrue(process_one(self.app.config, self.db, fail))
        with self.db() as db:
            row = db.execute('SELECT * FROM mail_outbox').fetchone()
            self.assertEqual(row['attempts'], 1)
            self.assertEqual(row['last_error'], 'SMTPException')
            db.execute('UPDATE mail_outbox SET available=0,lease_until=?', (int(time.time()) + 60,))
        self.assertFalse(process_one(self.app.config, self.db, fail))
        with self.db() as db:
            db.execute('UPDATE mail_outbox SET lease_until=0')
        sent = []
        self.assertTrue(process_one(self.app.config, self.db, lambda config, item: sent.append(item['recipient'])))
        self.assertEqual(sent, ['alice@example.com'])
        with self.db() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM mail_outbox').fetchone()[0], 0)

    def test_reset_mail_can_use_all_eight_attempts_before_expiry(self):
        headers = self.admin()
        self.signup()
        self.verify()
        self.assertEqual(self.post('auth/forgot-password', {'email': 'alice@example.com'}).status_code, 202)
        now = int(time.time())
        with self.db() as db:
            expires = db.execute('SELECT expires FROM mail_outbox').fetchone()[0]

        def unavailable(_, item):
            if item['attempts'] == 7:
                self.assertEqual(self.client.get('/api/admin/mail').json['failed'], 0)
                self.assertEqual(self.post('admin/mail/retry', {'password': PASSWORD}, headers=headers).status_code, 200)
                with self.db() as db:
                    self.assertEqual(db.execute('SELECT attempts FROM mail_outbox').fetchone()[0], 8)
            raise smtplib.SMTPException('relay unavailable')

        with patch('backend.mail.time.time', side_effect=lambda: now):
            for attempt in range(1, 9):
                self.assertLess(now, expires)
                self.assertTrue(process_one(self.app.config, self.db, unavailable))
                with self.db() as db:
                    row = db.execute('SELECT attempts,available FROM mail_outbox').fetchone()
                    self.assertEqual(row['attempts'], attempt)
                if attempt < 8:
                    now = row['available']
            self.assertEqual(self.client.get('/api/admin/mail').json['failed'], 1)
            now = expires - 1
            self.assertFalse(process_one(self.app.config, self.db, lambda *_: self.fail('A ninth attempt was sent')))

    def test_admin_can_retry_reset_mail_scheduled_past_expiry(self):
        headers = self.admin()
        self.signup()
        self.verify()
        self.assertEqual(self.post('auth/forgot-password', {'email': 'alice@example.com'}).status_code, 202)
        token = self.token('reset')

        def unavailable(*_):
            raise smtplib.SMTPException('relay unavailable')

        with self.db() as db:
            now = db.execute('SELECT expires FROM mail_outbox').fetchone()[0] - 20
        with patch('backend.mail.time.time', return_value=now):
            self.assertTrue(process_one(self.app.config, self.db, unavailable))
            self.assertEqual(self.client.get('/api/admin/mail').json['failed'], 1)
            self.assertEqual(self.post('admin/mail/retry', {'password': PASSWORD}, headers=headers).status_code, 200)
            self.assertEqual(self.client.get('/api/admin/mail').json['failed'], 0)
            self.assertEqual(self.token('reset'), token)
            with self.db() as db:
                self.assertEqual(db.execute('SELECT attempts FROM mail_outbox').fetchone()[0], 1)
            delivered = []
            self.assertTrue(process_one(self.app.config, self.db, lambda _, item: delivered.append(item['recipient'])))
            self.assertEqual(delivered, ['alice@example.com'])
            self.assertEqual(self.post('auth/reset-password', {'token': token, 'password': PASSWORD}).status_code, 200)

    def test_production_smtp_config_requires_tls_and_real_sender(self):
        with self.assertRaises(ValueError):
            create_app({'APP_ENV': 'production', 'APP_ORIGIN': 'https://books.example.com', 'DATABASE_PATH': self.path})
        with self.assertRaises(ValueError):
            create_app({'DATABASE_PATH': self.path, 'SMTP_USER': 'user', 'SMTP_PASSWORD': 'password', 'SMTP_TLS': 'none'})

    def test_operator_bootstrap_and_recovery_invalidate_links(self):
        with patch.dict(os.environ, {'DATABASE_PATH': self.path}), patch('sys.argv', ['manage', 'create-user', 'operator', '--email', 'operator@example.com', '--admin']), patch('getpass.getpass', return_value=PASSWORD):
            main()
        response = self.login('operator')
        self.assertTrue(response.json['is_admin'])
        self.post('auth/forgot-password', {'email': 'operator@example.com'})
        token = self.token('reset')
        with patch.dict(os.environ, {'DATABASE_PATH': self.path}), patch('sys.argv', ['manage', 'set-email', 'operator', 'new@example.com']):
            main()
        self.assertEqual(self.client.get('/api/auth/me').status_code, 401)
        self.assertEqual(self.post('auth/reset-password', {'token': token, 'password': PASSWORD}).status_code, 400)
        with self.db() as db:
            self.assertEqual(db.execute('SELECT email FROM users').fetchone()[0], 'new@example.com')

    def test_admin_mail_retry_requires_password_and_csrf(self):
        headers = self.admin(); self.signup()
        with self.db() as db:
            db.execute('UPDATE mail_outbox SET attempts=8')
        self.assertEqual(self.client.get('/api/admin/mail').json['failed'], 1)
        self.assertEqual(self.post('admin/mail/retry', {'password': PASSWORD}).status_code, 403)
        self.assertEqual(self.post('admin/mail/retry', {'password': 'wrong'}, headers=headers).status_code, 403)
        self.assertEqual(self.post('admin/mail/retry', {'password': PASSWORD}, headers=headers).status_code, 200)
        self.assertEqual(self.client.get('/api/admin/mail').json['failed'], 0)
        with self.db() as db:
            db.execute('UPDATE mail_outbox SET expires=0')
        self.assertFalse(process_one(self.app.config, self.db, lambda *_: self.fail('Expired mail delivered')))

    def test_smtp_uses_verified_tls_before_credentials(self):
        item = {'id': 1, 'recipient': 'alice@example.com', 'subject': 'Test', 'body': 'private token body'}
        config = dict(self.app.config, SMTP_TLS='starttls', SMTP_USER='user', SMTP_PASSWORD='secret')
        with patch('backend.mail.smtplib.SMTP') as smtp:
            deliver(config, item)
            calls = smtp.return_value.__enter__.return_value.method_calls
            self.assertEqual([call[0] for call in calls], ['starttls', 'login', 'send_message'])
            self.assertTrue(calls[0].kwargs['context'].check_hostname)


if __name__ == '__main__':
    unittest.main()
