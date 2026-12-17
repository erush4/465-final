"""Bounded local security probes; no external traffic or persistent app data.

Run from the repository root: .venv/bin/python security_review/probe_followup.py
Passing assertions confirm the documented observations, including weaknesses.
This is an evidence harness, not a suite asserting that the app is secure.
"""
import http.cookiejar
import json
from pathlib import Path
import re
import sys
import tempfile
import threading
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.server import create_app, database, password_hash
from backend.mail import process_one
from frontend.server import create_app as frontend_app
from werkzeug.serving import make_server, WSGIRequestHandler


class QuietHandler(WSGIRequestHandler):
    def log_request(self, *args, **kwargs):
        pass


def run():
    observations = []
    def record(name, actual, expected):
        assert actual == expected, (name, actual, expected)
        observations.append({'check': name, 'observed': actual})

    with tempfile.TemporaryDirectory(prefix='margin-review-') as temp:
        db_path = temp + '/review.db'
        app = create_app({'DATABASE_PATH': db_path, 'TESTING': False})
        # Keep expected error tracebacks out of the console; results record status/body.
        app.logger.disabled = True
        with database(db_path) as db:
            for username in ('owner', 'other'):
                db.execute('INSERT INTO users(username,password_hash,email) VALUES (?,?,?)',
                           (username, password_hash('review owner password'), username + '@example.com'))
        backend = make_server('127.0.0.1', 0, app, threaded=True, request_handler=QuietHandler)
        front = frontend_app({'API_URL': f'http://127.0.0.1:{backend.server_port}'})
        front.logger.disabled = True
        frontend = make_server('127.0.0.1', 0, front, threaded=True, request_handler=QuietHandler)
        threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (backend, frontend)]
        for thread in threads:
            thread.start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        headers = {'Host': 'localhost', 'Origin': 'http://localhost:3000',
                   'X-Margin-Request': '1', 'Content-Type': 'application/json'}

        def fetch(path, body=None, method=None, extra=None, omit=()):
            outgoing = dict(headers, **(extra or {}))
            for name in omit:
                outgoing.pop(name, None)
            data = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else None)
            req = urllib.request.Request(f'http://127.0.0.1:{frontend.server_port}' + path,
                                         data=data, headers=outgoing, method=method)
            try:
                result = opener.open(req, timeout=10)
            except urllib.error.HTTPError as exc:
                result = exc
            with result:
                raw = result.read()
                return result.status, json.loads(raw) if raw else {}, dict(result.headers)

        try:
            record('anonymous shelf rejected over HTTP', fetch('/api/books')[0], 401)
            for path in ('/.env', '/backend/server.py', '/%2e%2e/backend/server.py', '/api/http://example.com'):
                record('file/proxy rejection ' + path, fetch(path)[0], 404)
            code, user, response_headers = fetch('/api/auth/login', {'username': 'owner', 'password': 'review owner password'})
            record('HTTP login', code, 200)
            record('HTTP session HttpOnly', 'HttpOnly' in response_headers.get('Set-Cookie', ''), True)
            csrf = {'X-CSRF-Token': user['csrf']}
            book = {'title': "<img src=x onerror=alert(1)>' OR 1=1--", 'author': 'Review', 'status': 'Reading'}
            record('missing Origin rejected', fetch('/api/books', book, extra=csrf, omit=('Origin',))[0], 403)
            record('missing CSRF rejected', fetch('/api/books', book)[0], 403)
            code, result, _ = fetch('/api/books', book, extra=csrf)
            record('SQL/HTML-shaped title stored as data', code, 201)
            book_id = result['id']
            record('stored title round trip', fetch('/api/books')[1][0]['title'], book['title'])
            for method in ('PATCH', 'DELETE'):
                for number in ('9223372036854775808', '18446744073709551616'):
                    record('oversized ID ' + method + ' ' + number,
                           fetch('/api/books/' + number, {'status': 'Reading'}, method, csrf)[0], 404)
            code, other, _ = fetch('/api/auth/login', {'username': 'other', 'password': 'review owner password'})
            record('other account login', code, 200)
            record('other account shelf empty', fetch('/api/books')[1], [])
            record('cross-account delete', fetch('/api/books/' + str(book_id), {}, 'DELETE', {'X-CSRF-Token': other['csrf']})[0], 404)
            record('ordinary user admin rejected', fetch('/api/admin/users')[0], 403)
            for i in range(11):
                code = fetch('/api/auth/login', {'username': 'guess-target', 'password': 'wrong'},
                            extra={'X-Margin-Client-IP': f'192.0.2.{i+1}', 'X-Forwarded-For': f'192.0.2.{i+1}'})[0]
                record('frontend overwrites spoofed source ' + str(i+1), code, 401 if i < 10 else 429)
            # These JSON escapes reach the real HTTP proxy and backend.
            for label, body in (
                ('surrogate username', {'username': '\ud800', 'password': 'wrong'}),
                ('surrogate password', {'username': 'unicode-test', 'password': '\ud800'}),
            ):
                code, body_result, _ = fetch('/api/auth/login', body)
                record(label + ' HTTP status', code, 500)
                record(label + ' generic response', body_result, {'error': 'Internal Server Error'})
            nested = b'[' * 1100 + b'0' + b']' * 1100
            record('nested JSON under 8KiB rejected', fetch('/api/auth/signup', nested)[0], 400)
            record('health survives malformed input', fetch('/api/health')[0], 200)
        finally:
            for server in (frontend, backend):
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join(timeout=3)

        # Actual peers are simulated here, not spoofable HTTP headers at the frontend.
        client = app.test_client()
        auth_headers = {'Origin': 'http://localhost:3000', 'X-Margin-Request': '1'}
        def post(route, body, peer='198.51.100.1'):
            return client.post('/api/auth/' + route, json=body, headers=auth_headers,
                               environ_overrides={'REMOTE_ADDR': peer})
        for i in range(10):
            record('source A bad password ' + str(i+1),
                   post('login', {'username': 'owner', 'password': 'wrong'}).status_code, 401)
        record('source A exhausted', post('login', {'username': 'owner', 'password': 'wrong'}).status_code, 429)
        record('source B gets another password guess',
               post('login', {'username': 'owner', 'password': 'wrong'}, '198.51.100.2').status_code, 401)
        record('source B correct password still works',
               post('login', {'username': 'owner', 'password': 'review owner password'}, '198.51.100.2').status_code, 200)

        # Model exhausted delivery retries; use no SMTP server or external recipient.
        record('request recovery', post('forgot-password', {'email': 'owner@example.com'}).status_code, 202)
        with database(db_path) as db:
            item = db.execute("SELECT * FROM mail_outbox WHERE purpose='reset'").fetchone()
            db.execute('UPDATE mail_outbox SET attempts=8,available=0 WHERE id=?', (item['id'],))
        record('resend after exhausted retries', post('forgot-password', {'email': 'owner@example.com'}).status_code, 202)
        with database(db_path) as db:
            after = db.execute('SELECT * FROM mail_outbox WHERE id=?', (item['id'],)).fetchone()
            record('resend leaves failed delivery unchanged', [after['attempts'], after['body'] == item['body']], [8, True])
        record('worker cannot deliver exhausted item', process_one(app.config, lambda: database(db_path),
                   lambda *_: (_ for _ in ()).throw(AssertionError('Unexpected delivery'))), False)
        token = re.search(r'#reset=([A-Za-z0-9_-]+)', item['body'])[1]
        record('original recovery token remains usable',
               post('reset-password', {'token': token, 'password': 'new review owner password'}).status_code, 200)

    print(json.dumps({'checks': len(observations), 'observations': observations}, indent=2))


if __name__ == '__main__':
    run()
