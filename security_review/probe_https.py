"""Demonstrate production transport boundaries with disposable data and loopback HTTP.

Run: .venv/bin/python security_review/probe_https.py
Passing checks confirm current behavior, including acceptance of direct HTTP.
No real credentials, SMTP delivery, public listeners, or external targets are used.
"""
import http.client
import json
from pathlib import Path
import sys
import tempfile
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.server import create_app, database, password_hash
from frontend.server import create_app as frontend_app
from werkzeug.serving import make_server, WSGIRequestHandler


class QuietHandler(WSGIRequestHandler):
    def log_request(self, *args, **kwargs):
        pass


def run():
    origin = 'https://books.example.com'
    config = {'APP_ENV': 'production', 'APP_ORIGIN': origin}
    with tempfile.TemporaryDirectory(prefix='margin-transport-') as temp:
        app = create_app(dict(config, DATABASE_PATH=temp + '/test.db', SMTP_TLS='starttls',
                              SMTP_HOST='smtp.example.com', MAIL_FROM='noreply@example.com',
                              SMTP_USER='', SMTP_PASSWORD='', SMTP_PASSWORD_FILE=''))
        with database(app.config['DATABASE_PATH']) as db:
            db.execute('INSERT INTO users(username,password_hash) VALUES (?,?)',
                       ('transportcheck', password_hash('disposable transport password')))
        backend = make_server('127.0.0.1', 0, app, threaded=True, request_handler=QuietHandler)
        front = frontend_app(dict(config, API_URL=f'http://127.0.0.1:{backend.server_port}'))
        frontend = make_server('127.0.0.1', 0, front, threaded=True, request_handler=QuietHandler)
        threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (backend, frontend)]
        for thread in threads:
            thread.start()
        observations = {}
        try:
            for label, server in (('frontend', frontend), ('backend', backend)):
                conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
                try:
                    conn.request('POST', '/api/auth/login',
                                 json.dumps({'username': 'transportcheck', 'password': 'disposable transport password'}),
                                 headers={'Host': 'books.example.com', 'Origin': origin,
                                          'X-Margin-Request': '1', 'Content-Type': 'application/json'})
                    response = conn.getresponse()
                    result = json.loads(response.read())
                    assert response.status == 200 and result['username'] == 'transportcheck'
                    observations[label + '_direct_http_login_status'] = response.status
                    observations[label + '_secure_cookie'] = 'Secure;' in response.getheader('Set-Cookie', '')
                    assert observations[label + '_secure_cookie']
                    if label == 'frontend':
                        observations['frontend_hsts'] = response.getheader('Strict-Transport-Security')
                        assert observations['frontend_hsts'] == 'max-age=31536000'
                finally:
                    conn.close()
            for label, factory, extra in (
                ('frontend', frontend_app, {}),
                ('backend', create_app, {'DATABASE_PATH': temp + '/guard.db'}),
            ):
                try:
                    factory(dict(config, **extra, APP_ORIGIN='http://books.example.com'))
                except ValueError:
                    observations[label + '_http_config_rejected'] = True
                else:
                    raise AssertionError('Production HTTP origin was accepted')
        finally:
            for server in (frontend, backend):
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join(timeout=3)
        print(json.dumps(observations, indent=2))


if __name__ == '__main__':
    run()
