"""Regression tests for the findings in REPORT.md. Passing means the defenses hold.

Run: .venv/bin/python -m unittest discover -s security_review -v
Uses only temporary databases, Flask test clients, and simulated email delivery.
"""
import re
import tempfile
import time
import unittest
from unittest.mock import patch

from backend.mail import process_one
from backend.server import create_app, database


HEADERS = {'Origin': 'http://localhost:3000', 'X-Margin-Request': '1'}
ATTACK_PASSWORD = 'attacker chosen password'
OWNER_PASSWORD = 'owner chosen password'


class SecurityFindings(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = self.temp.name + '/isolated.db'
        self.app = create_app({'TESTING': True, 'DATABASE_PATH': self.path})
        self.attacker = self.app.test_client()
        self.owner = self.app.test_client()

    def post(self, client, route, body):
        # Different actual peer addresses, without relying on trusted proxy headers.
        peer = '192.0.2.1' if client is self.attacker else '192.0.2.2'
        return client.post('/api/auth/' + route, json=body, headers=HEADERS,
                           environ_overrides={'REMOTE_ADDR': peer})

    def signup(self, client, password, username='victim', email='victim@example.com'):
        return self.post(client, 'signup', dict(username=username, email=email, password=password))

    def login(self, client, password):
        return self.post(client, 'login', dict(username='victim', password=password))

    def mailbox_token(self, purpose):
        # Represents the OWNER reading their inbox. The attacker never receives this.
        with database(self.path) as db:
            body = db.execute('SELECT body FROM mail_outbox WHERE purpose=? ORDER BY id DESC LIMIT 1',
                              (purpose,)).fetchone()[0]
        return re.search('#' + purpose + r'=([A-Za-z0-9_-]+)', body)[1]

    def verified_owner(self):
        self.assertEqual(self.signup(self.owner, OWNER_PASSWORD).status_code, 202)
        self.assertEqual(self.post(self.owner, 'verify-email',
                                  {'token': self.mailbox_token('verify'), 'password': OWNER_PASSWORD}).status_code, 200)

    def test_f1_email_owner_sets_password_when_verifying(self):
        self.assertEqual(self.signup(self.attacker, ATTACK_PASSWORD).status_code, 202)
        self.assertEqual(self.login(self.attacker, ATTACK_PASSWORD).status_code, 401)
        self.assertEqual(self.signup(self.owner, OWNER_PASSWORD).status_code, 202)
        token = self.mailbox_token('verify')
        self.assertEqual(self.post(self.owner, 'verify-email', {'token': token}).status_code, 400)
        self.assertEqual(self.post(self.owner, 'verify-email', {
            'token': token, 'password': OWNER_PASSWORD}).status_code, 200)
        self.assertEqual(self.login(self.attacker, ATTACK_PASSWORD).status_code, 401)
        self.assertEqual(self.login(self.owner, OWNER_PASSWORD).status_code, 200)

    def test_f2_expired_reservations_are_released_by_mail_cleanup(self):
        self.assertEqual(self.signup(self.attacker, ATTACK_PASSWORD).status_code, 202)
        future = int(time.time()) + 2 * 86400
        with patch('time.time', return_value=future):
            self.assertFalse(process_one(self.app.config, lambda: database(self.path),
                                         lambda *_: self.fail('Expired email was delivered')))
            # Expired usernames can be registered with a different email.
            self.assertEqual(self.signup(self.owner, OWNER_PASSWORD,
                                         email='owner@example.net').status_code, 202)
            # Expired emails can be registered with a different username.
            self.assertEqual(self.signup(self.owner, OWNER_PASSWORD,
                                         username='different-name').status_code, 202)
            with database(self.path) as db:
                rows = db.execute('SELECT username,email,email_verified FROM users ORDER BY id').fetchall()
                self.assertEqual([(r['username'], r['email']) for r in rows],
                                 [('victim', 'owner@example.net'), ('different-name', 'victim@example.com')])
                self.assertTrue(all(not r['email_verified'] for r in rows))
                self.assertEqual(db.execute('SELECT COUNT(*) FROM email_tokens').fetchone()[0], 2)
                self.assertEqual(db.execute('SELECT COUNT(*) FROM mail_outbox').fetchone()[0], 2)

    def test_f2_signup_reclaims_expired_reservations_without_mail_worker(self):
        self.verified_owner()
        self.assertEqual(self.signup(self.attacker, ATTACK_PASSWORD,
                                     username='pending', email='pending@example.net').status_code, 202)
        stale_token = self.mailbox_token('verify')
        with patch('time.time', return_value=int(time.time()) + 2 * 86400):
            self.assertEqual(self.signup(self.owner, OWNER_PASSWORD,
                                         username='pending', email='pending@example.net').status_code, 202)
            self.assertEqual(self.post(self.owner, 'verify-email', {
                'token': stale_token, 'password': ATTACK_PASSWORD}).status_code, 400)
            self.assertEqual(self.post(self.owner, 'verify-email', {
                'token': self.mailbox_token('verify'), 'password': OWNER_PASSWORD}).status_code, 200)
            self.assertEqual(self.login(self.owner, OWNER_PASSWORD).status_code, 200)
            with database(self.path) as db:
                self.assertEqual(db.execute('SELECT COUNT(*) FROM users WHERE email_verified=1').fetchone()[0], 2)
                self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])

    def test_signup_without_password_and_no_successful_login_penalty(self):
        self.assertEqual(self.post(self.owner, 'signup', {
            'username': 'victim', 'email': 'victim@example.com'}).status_code, 202)
        self.assertEqual(self.post(self.owner, 'verify-email', {
            'token': self.mailbox_token('verify'), 'password': OWNER_PASSWORD}).status_code, 200)
        for _ in range(12):
            self.assertEqual(self.login(self.owner, OWNER_PASSWORD).status_code, 200)

    def test_recovery_clears_same_source_account_penalty(self):
        self.verified_owner()
        for _ in range(10):
            self.assertEqual(self.login(self.owner, 'wrong').status_code, 401)
        self.assertEqual(self.login(self.owner, OWNER_PASSWORD).status_code, 429)
        self.assertEqual(self.post(self.owner, 'forgot-password', {
            'email': 'victim@example.com'}).status_code, 202)
        self.assertEqual(self.post(self.owner, 'reset-password', {
            'token': self.mailbox_token('reset'), 'password': OWNER_PASSWORD}).status_code, 200)
        self.assertEqual(self.login(self.owner, OWNER_PASSWORD).status_code, 200)

    def test_f3_bad_logins_do_not_block_owner_or_recovery(self):
        self.verified_owner()
        for _ in range(10):
            self.assertEqual(self.login(self.attacker, 'wrong password').status_code, 401)
        self.assertEqual(self.login(self.attacker, ATTACK_PASSWORD).status_code, 429)
        self.assertEqual(self.login(self.owner, OWNER_PASSWORD).status_code, 200)
        self.assertEqual(self.post(self.owner, 'forgot-password',
                                  {'email': 'victim@example.com'}).status_code, 202)
        new_password = 'new owner chosen password'
        self.assertEqual(self.post(self.owner, 'reset-password', {
            'token': self.mailbox_token('reset'), 'password': new_password
        }).status_code, 200)
        self.assertEqual(self.login(self.owner, new_password).status_code, 200)

    def test_f4_anonymous_resends_preserve_reset_link_and_owner_quota(self):
        self.verified_owner()
        self.assertEqual(self.post(self.owner, 'forgot-password',
                                  {'email': 'victim@example.com'}).status_code, 202)
        original_token = self.mailbox_token('reset')
        for _ in range(2):
            self.assertEqual(self.post(self.attacker, 'forgot-password',
                                      {'email': 'victim@example.com'}).status_code, 202)
        self.assertEqual(self.post(self.owner, 'reset-password', {
            'token': original_token, 'password': 'new owner chosen password'
        }).status_code, 200)
        self.assertEqual(self.post(self.owner, 'forgot-password',
                                  {'email': 'victim@example.com'}).status_code, 202)


if __name__ == '__main__':
    unittest.main(verbosity=2)
