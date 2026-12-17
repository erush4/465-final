"""Build and test an isolated Docker stack; removes only its own test volume."""
import http.cookiejar
import json
import re
import subprocess
import time
import urllib.error
import urllib.request

COMMAND = ['docker', 'compose', '-p', 'margin-smoke', '-f', 'compose.yaml', '-f', 'tests/compose.smoke.yaml']
ORIGIN = 'http://localhost:13000'


def compose(*args):
    subprocess.run([*COMMAND, *args], check=True)


def client():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def request(opener, path, method='GET', data=None, csrf=None):
    if path.startswith('/api/auth/') and method == 'POST':
        time.sleep(.55)  # Stay within the gateway's normal authentication rate.
    headers = {'Content-Type': 'application/json', 'Origin': ORIGIN, 'X-Margin-Request': '1'}
    if csrf:
        headers['X-CSRF-Token'] = csrf
    req = urllib.request.Request(ORIGIN + path, method=method, headers=headers, data=json.dumps(data).encode() if data is not None else None)
    try:
        response = opener.open(req, timeout=10)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        body = response.read()
        return response.status, json.loads(body) if 'application/json' in response.headers.get('Content-Type', '') else body, response.headers


def mail_token(recipient, purpose):
    for _ in range(80):
        with urllib.request.urlopen('http://localhost:18025/api/v1/messages', timeout=5) as response:
            messages = json.load(response)['messages']
        for summary in messages:
            with urllib.request.urlopen('http://localhost:18025/api/v1/message/' + summary['ID'], timeout=5) as response:
                message = json.load(response)
            if any(address['Address'] == recipient for address in message['To']):
                match = re.search(r'#' + purpose + r'=([A-Za-z0-9_-]{43})', message['Text'])
                if match:
                    return match[1]
        time.sleep(.25)
    raise AssertionError('Transactional email was not delivered to Mailpit')


try:
    compose('up', '--build', '-d', '--wait', '--wait-timeout', '120')
    compose('exec', '-T', 'backend', 'python', '-c', "from backend.server import database,password_hash; h=password_hash('smoke-test-password-only');\nwith database('/data/books.db') as db:\n for u in ('alice','bob'): db.execute('INSERT INTO users(username,password_hash) VALUES (?,?)',(u,h))")
    alice, bob = client(), client()
    status, _, headers = request(alice, '/')
    assert status == 200 and "frame-ancestors 'none'" in headers['Content-Security-Policy']
    assert request(alice, '/api/books')[0] == 401
    status, login, headers = request(alice, '/api/auth/login', 'POST', {'username': 'alice', 'password': 'smoke-test-password-only'})
    assert status == 200 and 'HttpOnly' in headers['Set-Cookie']
    csrf = login['csrf']
    status, book, _ = request(alice, '/api/books', 'POST', {'title': 'Smoke test', 'author': 'Margin', 'status': 'Reading'}, csrf)
    assert status == 201
    book_id = book['id']
    assert request(alice, '/api/books')[1][0]['title'] == 'Smoke test'
    assert request(alice, f'/api/books/{book_id}', 'PATCH', {'status': 'Finished'})[0] == 403
    bob_login = request(bob, '/api/auth/login', 'POST', {'username': 'bob', 'password': 'smoke-test-password-only'})[1]
    assert request(bob, '/api/books')[1] == []
    assert request(bob, f'/api/books/{book_id}', 'DELETE', csrf=bob_login['csrf'])[0] == 404
    assert request(alice, f'/api/books/{book_id}', 'PATCH', {'status': 'Finished'}, csrf)[0] == 200
    compose('restart', 'backend')
    for attempt in range(40):
        if request(alice, '/api/health')[0] == 200:
            break
        time.sleep(.25)
    assert request(alice, '/api/books')[1][0]['status'] == 'Finished'
    assert request(alice, f'/api/books/{book_id}', 'DELETE', csrf=csrf)[0] == 200
    assert request(alice, '/api/auth/logout', 'POST', {}, csrf)[0] == 200
    assert request(alice, '/api/auth/me')[0] == 401
    # Full self-service flow through actual SMTP and the separate queue worker.
    newcomer = client()
    credentials = {'username': 'reader', 'email': 'reader@example.com', 'password': 'smoke-test-password-only'}
    assert request(newcomer, '/api/auth/signup', 'POST', credentials)[0] == 202
    assert request(newcomer, '/api/auth/login', 'POST', credentials)[0] == 401
    token = mail_token('reader@example.com', 'verify')
    assert request(newcomer, '/api/auth/verify-email', 'POST', {'token': token, 'password': credentials['password']})[0] == 200
    assert request(newcomer, '/api/auth/verify-email', 'POST', {'token': token, 'password': credentials['password']})[0] == 400
    assert request(newcomer, '/api/auth/login', 'POST', credentials)[0] == 200
    assert request(newcomer, '/api/admin/users')[0] == 403
    assert request(newcomer, '/api/auth/forgot-password', 'POST', {'email': credentials['email']})[0] == 202
    token = mail_token('reader@example.com', 'reset')
    assert request(newcomer, '/api/auth/reset-password', 'POST', {'token': token, 'password': 'updated smoke-test password'})[0] == 200
    assert request(newcomer, '/api/books')[0] == 401
    assert request(newcomer, '/api/auth/login', 'POST', credentials)[0] == 401
    credentials['password'] = 'updated smoke-test password'
    assert request(newcomer, '/api/auth/login', 'POST', credentials)[0] == 200
    compose('exec', '-T', 'backend', 'python', '-m', 'backend.manage', 'promote-admin', 'alice')
    login = request(alice, '/api/auth/login', 'POST', {'username': 'alice', 'password': 'smoke-test-password-only'})[1]
    assert login['is_admin'] is True
    status, users, _ = request(alice, '/api/admin/users?q=reader')
    assert status == 200 and users['total'] == 1
    reader_id = users['users'][0]['id']
    assert request(alice, f'/api/admin/users/{reader_id}', 'POST', {'action': 'disable', 'password': 'smoke-test-password-only'}, login['csrf'])[0] == 200
    assert request(newcomer, '/api/auth/me')[0] == 401
    print('PASS: SMTP delivery, signup, verification, reset, admin permissions and disable; real containers, frontend proxy, login/cookies, CSRF, isolation, CRUD, restart persistence, logout')
finally:
    compose('down', '-v', '--remove-orphans')
