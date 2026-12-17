from contextlib import closing
import hashlib
import os
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from backend.server import create_app, database, initialize, password_hash
from frontend.server import create_app as frontend_app
from backend.manage import main

ORIGIN = 'http://localhost:3000'
HEADERS = {'Origin': ORIGIN, 'X-Margin-Request': '1'}


class AuthenticationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hashed = password_hash('test password with enough entropy')

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = self.temp.name + '/books.db'
        self.app = create_app({'TESTING': True, 'DATABASE_PATH': self.path})
        self.client = self.app.test_client()
        with database(self.path) as db:
            for username in ('alice', 'bob'):
                db.execute('INSERT INTO users(username,password_hash) VALUES (?,?)', (username, self.hashed))

    def tearDown(self):
        self.temp.cleanup()

    def login(self, client=None, username='alice'):
        client = client or self.client
        response = client.post('/api/auth/login', json={'username': username, 'password': 'test password with enough entropy'}, headers=HEADERS)
        self.assertEqual(response.status_code, 200)
        return dict(HEADERS, **{'X-CSRF-Token': response.json['csrf']})

    def add(self, headers):
        return self.client.post('/api/books', json={'title': 'Dune', 'author': 'Frank Herbert', 'status': 'Reading'}, headers=headers)

    def test_anonymous_cannot_access_or_modify_books(self):
        self.assertEqual(self.client.get('/api/books').status_code, 401)
        self.assertEqual(self.add(HEADERS).status_code, 401)
        self.assertEqual(self.client.delete('/api/books/1', headers=HEADERS).status_code, 401)
        self.assertEqual(self.client.get('/api/health').status_code, 200)

    def test_login_cookie_and_csrf(self):
        headers = self.login()
        cookie = self.client.get_cookie('margin_session')
        self.assertTrue(cookie.http_only)
        self.assertEqual(cookie.same_site, 'Lax')
        self.assertEqual(self.client.get('/api/auth/me').json['username'], 'alice')
        self.assertEqual(self.add(HEADERS).status_code, 403)
        self.assertEqual(self.add(dict(headers, Origin='https://evil.example')).status_code, 403)
        self.assertEqual(self.add(dict(headers, **{'X-CSRF-Token': 'é'})).status_code, 403)
        self.assertEqual(self.add({k: v for k, v in headers.items() if k != 'Origin'}).status_code, 403)
        self.assertEqual(self.add(headers).status_code, 201)
        with database(self.path) as db:
            stored = db.execute('SELECT token_hash FROM sessions').fetchone()[0]
            self.assertEqual(stored, hashlib.sha256(cookie.value.encode()).hexdigest())
            self.assertNotEqual(stored, cookie.value)

    def test_users_cannot_access_each_others_books(self):
        alice_headers = self.login()
        book_id = self.add(alice_headers).json['id']
        bob = self.app.test_client()
        bob_headers = self.login(bob, 'bob')
        self.assertEqual(bob.get('/api/books').json, [])
        self.assertEqual(bob.patch(f'/api/books/{book_id}', json={'status': 'Finished'}, headers=bob_headers).status_code, 404)
        self.assertEqual(bob.delete(f'/api/books/{book_id}', headers=bob_headers).status_code, 404)
        self.assertEqual(self.client.patch(f'/api/books/{book_id}', json={'status': 'Finished'}, headers=alice_headers).status_code, 200)
        self.assertEqual(self.client.get('/api/books').json[0]['status'], 'Finished')
        self.assertEqual(self.client.delete(f'/api/books/{book_id}', headers=alice_headers).status_code, 200)
        self.assertEqual(self.client.get('/api/books').json, [])

    def test_book_id_storage_boundaries(self):
        headers = self.login()
        book_id = self.add(headers).json['id']
        for value in (0, 9223372036854775807, 9223372036854775808, 18446744073709551616):
            for method in ('PATCH', 'DELETE'):
                with self.subTest(value=value, method=method):
                    response = self.client.open(f'/api/books/{value}', method=method,
                                                json={'status': 'Reading'}, headers=headers)
                    self.assertEqual(response.status_code, 404)
        self.assertEqual(self.client.get('/api/books').json[0]['id'], book_id)
        anonymous = self.app.test_client()
        self.assertEqual(anonymous.delete('/api/books/9223372036854775808', headers=HEADERS).status_code, 401)

    def test_logout_revokes_copied_cookie(self):
        headers = self.login()
        copied = self.client.get_cookie('margin_session').value
        self.assertEqual(self.client.post('/api/auth/logout', json={}, headers=headers).status_code, 200)
        self.client.set_cookie('margin_session', copied)
        self.assertEqual(self.client.get('/api/books').status_code, 401)

    def test_expired_session(self):
        self.login()
        with database(self.path) as db:
            db.execute('UPDATE sessions SET expires=?', (int(time.time()) - 1,))
        self.assertEqual(self.client.get('/api/auth/me').status_code, 401)

    def test_login_replaces_session(self):
        self.login()
        old = self.client.get_cookie('margin_session').value
        self.login()
        self.assertNotEqual(old, self.client.get_cookie('margin_session').value)
        with database(self.path) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM sessions').fetchone()[0], 1)

    def test_rate_limit_persists_across_app_instances(self):
        for _ in range(10):
            response = self.client.post('/api/auth/login', json={'username': 'alice', 'password': 'wrong'}, headers=HEADERS)
            self.assertEqual(response.status_code, 401)
        app2 = create_app({'TESTING': True, 'DATABASE_PATH': self.path})
        response = app2.test_client().post('/api/auth/login', json={'username': 'alice', 'password': 'wrong'}, headers=HEADERS)
        self.assertEqual(response.status_code, 429)
        self.assertIn('Retry-After', response.headers)

    def test_wrong_and_unknown_credentials_same_message(self):
        a = self.client.post('/api/auth/login', json={'username': 'alice', 'password': 'wrong'}, headers=HEADERS)
        b = self.client.post('/api/auth/login', json={'username': 'unknown', 'password': 'wrong'}, headers=HEADERS)
        self.assertEqual(a.status_code, 401)
        self.assertEqual(a.json, b.json)

    def test_invalid_input_and_size_limit(self):
        headers = self.login()
        for data in ([], {'title': '', 'author': 'a', 'status': 'Reading'}, {'title': 'a', 'author': 'a', 'status': 'invalid'}):
            self.assertEqual(self.client.post('/api/books', json=data, headers=headers).status_code, 400)
        self.assertEqual(self.client.post('/api/books', data='x' * 9000, content_type='application/json', headers=headers).status_code, 413)
        self.assertEqual(self.client.post('/api/books', data='{', content_type='application/json', headers=headers).status_code, 400)

    def test_production_secure_cookie_and_startup_guard(self):
        with self.assertRaises(ValueError):
            create_app({'APP_ENV': 'production', 'DATABASE_PATH': self.path})
        app = create_app({'APP_ENV': 'production', 'APP_ORIGIN': 'https://books.example.com', 'DATABASE_PATH': self.path, 'TESTING': True, 'SMTP_TLS': 'starttls', 'MAIL_FROM': 'noreply@example.com', 'SMTP_HOST': 'smtp.example.com'})
        response = app.test_client().post('/api/auth/login', json={'username': 'alice', 'password': 'test password with enough entropy'}, headers=dict(HEADERS, Origin='https://books.example.com'))
        self.assertEqual(response.status_code, 200)
        cookie = response.headers['Set-Cookie']
        for attribute in ('__Host-margin_session=', 'Secure', 'HttpOnly', 'SameSite=Lax', 'Path=/'):
            self.assertIn(attribute, cookie)
        self.assertNotIn('Domain=', cookie)

    def test_admin_reset_revokes_sessions_and_backup(self):
        self.login()
        env = {'DATABASE_PATH': self.path}
        with patch.dict(os.environ, env), patch('sys.argv', ['manage', 'reset-password', 'alice']), patch('getpass.getpass', return_value='another long test password'):
            main()
        self.assertEqual(self.client.get('/api/books').status_code, 401)
        destination = self.temp.name + '/backup.db'
        with patch.dict(os.environ, env), patch('sys.argv', ['manage', 'backup', destination]):
            main()
        with closing(sqlite3.connect(destination)) as db:
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
            self.assertEqual(db.execute('SELECT COUNT(*) FROM users').fetchone()[0], 2)
        self.assertEqual(os.stat(destination).st_mode & 0o777, 0o600)

    def test_migration_preserves_legacy_books_without_exposing_them(self):
        legacy = self.temp.name + '/legacy.db'
        with closing(sqlite3.connect(legacy)) as db, db:
            db.execute('CREATE TABLE books(id INTEGER PRIMARY KEY,title TEXT,author TEXT,status TEXT)')
            db.execute("INSERT INTO books VALUES(1,'Legacy','Author','Reading')")
        initialize(legacy)
        initialize(legacy)
        with database(legacy) as db:
            self.assertIsNone(db.execute('SELECT user_id FROM books').fetchone()[0])
            self.assertEqual(db.execute('SELECT title FROM books').fetchone()[0], 'Legacy')


class FrontendTests(unittest.TestCase):
    def setUp(self):
        self.client = frontend_app({'TESTING': True}).test_client()

    def test_static_and_headers(self):
        for path in ('/', '/style.css', '/app.js'):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200)
            self.assertIn("frame-ancestors 'none'", response.headers['Content-Security-Policy'])
            self.assertEqual(response.headers['X-Content-Type-Options'], 'nosniff')
            response.close()
        self.assertEqual(self.client.get('/server.py').status_code, 404)
        self.assertEqual(self.client.get('/api/http://evil.example').status_code, 404)
        self.assertEqual(self.client.get('/', headers={'Host': 'evil.example'}).status_code, 400)

    def test_https_hsts(self):
        client = frontend_app({'TESTING': True, 'APP_ENV': 'production', 'APP_ORIGIN': 'https://books.example.com'}).test_client()
        response = client.get('/', base_url='https://books.example.com')
        self.assertIn('max-age=', response.headers['Strict-Transport-Security'])
        response.close()


if __name__ == '__main__':
    unittest.main()
