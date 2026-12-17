"""Margin API. Run behind Gunicorn; self-service accounts and operator recovery are supported."""
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

STATUSES = ('Want to read', 'Reading', 'Finished')
USERNAME = re.compile(r'[a-z0-9][a-z0-9_.-]{2,39}\Z')
DUMMY_HASH = generate_password_hash('unused timing equalization password', method='scrypt:32768:8:1')


def validate_password(password):
    if not isinstance(password, str) or not 12 <= len(password) <= 128:
        raise ValueError('Password must contain 12–128 characters.')
    try:
        password.encode('utf-8')
    except UnicodeEncodeError:
        raise ValueError('Password must contain valid Unicode characters.') from None


def password_hash(password):
    validate_password(password)
    return generate_password_hash(password, method='scrypt:32768:8:1')


@contextmanager
def database(path):
    db = sqlite3.connect(path, timeout=0.25)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    try:
        with db:
            yield db
    finally:
        db.close()


def initialize(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    os.close(descriptor)
    os.chmod(path, 0o600)
    with database(path) as db:
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('BEGIN IMMEDIATE')
        if db.execute('PRAGMA user_version').fetchone()[0] > 3:
            raise RuntimeError('Database schema is newer than this application.')
        db.execute(
            'CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL)')
        db.execute(
            'CREATE TABLE IF NOT EXISTS books (id INTEGER PRIMARY KEY, title TEXT NOT NULL, author TEXT NOT NULL, status TEXT NOT NULL, user_id INTEGER REFERENCES users(id))')
        # Existing shared books remain unassigned until an operator explicitly claims them.
        if 'user_id' not in [row['name'] for row in db.execute('PRAGMA table_info(books)')]:
            db.execute('ALTER TABLE books ADD COLUMN user_id INTEGER REFERENCES users(id)')
        db.execute('CREATE INDEX IF NOT EXISTS books_owner ON books(user_id)')
        db.execute(
            'CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, csrf TEXT NOT NULL, expires INTEGER NOT NULL)')
        db.execute('CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id)')
        db.execute('CREATE TABLE IF NOT EXISTS login_attempts (account TEXT NOT NULL, created INTEGER NOT NULL)')
        db.execute('CREATE INDEX IF NOT EXISTS login_attempt_time ON login_attempts(created)')
        columns = {row['name'] for row in db.execute('PRAGMA table_info(users)')}
        for name, definition in {'email': 'TEXT', 'email_verified': 'INTEGER NOT NULL DEFAULT 1',
                                 'is_admin': 'INTEGER NOT NULL DEFAULT 0',
                                 'disabled': 'INTEGER NOT NULL DEFAULT 0', 'pending_expires': 'INTEGER'}.items():
            if name not in columns:
                db.execute(f'ALTER TABLE users ADD COLUMN {name} {definition}')
        if 'pending_expires' not in columns:
            db.execute('UPDATE users SET pending_expires=? WHERE email_verified=0', (int(time.time()) + 86400,))
        db.execute('CREATE UNIQUE INDEX IF NOT EXISTS users_email ON users(email) WHERE email IS NOT NULL')
        db.execute(
            'CREATE TABLE IF NOT EXISTS email_tokens (token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,purpose TEXT NOT NULL,expires INTEGER NOT NULL)')
        db.execute(
            'CREATE TABLE IF NOT EXISTS mail_outbox (id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,purpose TEXT NOT NULL,recipient TEXT NOT NULL,subject TEXT NOT NULL,body TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,available INTEGER NOT NULL,lease_until INTEGER NOT NULL DEFAULT 0,expires INTEGER NOT NULL,last_error TEXT)')
        db.execute(
            'CREATE TABLE IF NOT EXISTS auth_limits (scope TEXT NOT NULL,identity TEXT NOT NULL,created INTEGER NOT NULL)')
        db.execute('CREATE INDEX IF NOT EXISTS auth_limit_lookup ON auth_limits(scope,identity,created)')
        db.execute(
            'CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY,actor_id INTEGER REFERENCES users(id),target_id INTEGER REFERENCES users(id),action TEXT NOT NULL,created INTEGER NOT NULL)')
        db.execute('PRAGMA user_version=3')


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_mapping(DATABASE_PATH=os.environ.get('DATABASE_PATH', 'data/books.db'),
                            APP_ORIGIN=os.environ.get('APP_ORIGIN', 'http://localhost:3000'),
                            APP_ENV=os.environ.get('APP_ENV', 'development'), MAX_CONTENT_LENGTH=8192)
    if config:
        app.config.update(config)
    origin = urlsplit(app.config['APP_ORIGIN'])
    if (origin.scheme not in ('http', 'https') or not origin.hostname or origin.username or origin.password
            or origin.path or origin.query or origin.fragment):
        raise ValueError('APP_ORIGIN must be an exact origin without a trailing slash.')
    secure = origin.scheme == 'https'
    if app.config['APP_ENV'] == 'production' and not secure:
        raise ValueError('Production requires an HTTPS APP_ORIGIN.')
    from backend.mail import mail_config
    mail_config(app.config)
    cookie = '__Host-margin_session' if secure else 'margin_session'
    initialize(app.config['DATABASE_PATH'])

    def db():
        return database(app.config['DATABASE_PATH'])

    def error(message, status):
        return jsonify(error=message), status

    @app.errorhandler(HTTPException)
    def http_error(exc):
        return error(exc.name, exc.code)

    @app.errorhandler(sqlite3.OperationalError)
    def database_error(exc):
        app.logger.warning('Database operation unavailable: %s', type(exc).__name__)
        return error('Storage temporarily unavailable. Please try again.', 503)

    @app.after_request
    def headers(response):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response

    @app.before_request
    def authenticate():
        if request.method not in ('GET', 'HEAD', 'OPTIONS'):
            if request.headers.get('Origin') != app.config['APP_ORIGIN'] or request.headers.get(
                    'X-Margin-Request') != '1':
                return error('Request origin rejected.', 403)
        if request.path == '/api/health' or (
                request.path in {'/api/auth/login', '/api/auth/signup', '/api/auth/resend-verification',
                                 '/api/auth/verify-email', '/api/auth/forgot-password',
                                 '/api/auth/reset-password'} and request.method == 'POST'):
            return None
        token = request.cookies.get(cookie, '')
        if len(token) > 128:
            return error('Please sign in.', 401)
        digest = hashlib.sha256(token.encode()).hexdigest()
        with db() as conn:
            g.session = conn.execute(
                'SELECT s.*, u.username, u.email, u.is_admin FROM sessions s JOIN users u ON u.id=s.user_id WHERE token_hash=? AND expires>? AND u.disabled=0 AND u.email_verified=1',
                (digest, int(time.time()))).fetchone()
        if not g.session:
            return error('Please sign in.', 401)
        if request.method not in ('GET', 'HEAD', 'OPTIONS'):
            if not hmac.compare_digest(request.headers.get('X-CSRF-Token', '').encode(), g.session['csrf'].encode()):
                return error('Session verification failed. Refresh and try again.', 403)

    @app.get('/api/health')
    def health():
        with db() as conn:
            conn.execute('SELECT COUNT(*) FROM users').fetchone()
        return jsonify(status='ok')

    @app.post('/api/auth/login')
    def login():
        data = request.get_json()
        if not isinstance(data, dict):
            return error('Invalid credentials.', 400)
        username, password = data.get('username'), data.get('password')
        if not isinstance(username, str) or not isinstance(password, str) or len(username) > 100 or len(password) > 128:
            return error('Invalid credentials.', 400)
        username = username.strip().lower()
        if not USERNAME.fullmatch(username):
            return error('Invalid credentials.', 400)
        try:
            password.encode('utf-8')
        except UnicodeEncodeError:
            return error('Invalid credentials.', 400)
        from backend.accounts import clear_login_limit, client_ip, rate_limit
        # Pair the account quota with its source so strangers cannot lock out the owner.
        identity = client_ip() + ':' + username
        # Twenty every eighteen seconds preserves the 1,000-per-fifteen-minute ceiling.
        retry = rate_limit(db, 'login-source', identity, per_identity=10, per_ip=100, window=900,
                           global_limit=20, global_window=18, short_ip_limit=15)
        if retry:
            response = jsonify(error='Too many sign-in attempts. Try again later.')
            response.headers['Retry-After'] = str(retry)
            return response, 429
        now = int(time.time())
        with db() as conn:
            conn.execute('DELETE FROM sessions WHERE expires<=?', (now,))
            user = conn.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
        pending = user and user['password_hash'].startswith('!pending:')
        stored_hash = user['password_hash'] if user and not pending else DUMMY_HASH
        valid = check_password_hash(stored_hash, password)
        if not user or pending or not valid or user['disabled']:
            return error('Incorrect username or password.', 401)
        if not user['email_verified']:
            return error('Verify your email before signing in. You can request a new verification email below.', 403)
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with db() as conn:
            # A concurrent password reset must invalidate this login too.
            conn.execute('BEGIN IMMEDIATE')
            current = conn.execute('SELECT password_hash,disabled,email_verified FROM users WHERE id=?',
                                   (user['id'],)).fetchone()
            if not current or current[0] != user['password_hash'] or current['disabled'] or not current[
                'email_verified']:
                return error('Please try signing in again.', 401)
            conn.execute('DELETE FROM sessions WHERE token_hash=?',
                         (hashlib.sha256(request.cookies.get(cookie, '').encode()).hexdigest(),))
            clear_login_limit(conn, username)
            conn.execute('INSERT INTO sessions VALUES (?,?,?,?)',
                         (hashlib.sha256(token.encode()).hexdigest(), user['id'], csrf, now + 43200))
        response = jsonify(username=user['username'], csrf=csrf, is_admin=bool(user['is_admin']), email=user['email'])
        response.set_cookie(cookie, token, max_age=43200, secure=secure, httponly=True, samesite='Lax', path='/')
        return response

    @app.get('/api/auth/me')
    def me():
        return jsonify(username=g.session['username'], csrf=g.session['csrf'], is_admin=bool(g.session['is_admin']),
                       email=g.session['email'])

    @app.post('/api/auth/logout')
    def logout():
        with db() as conn:
            conn.execute('DELETE FROM sessions WHERE token_hash=?', (g.session['token_hash'],))
        response = jsonify(ok=True)
        response.delete_cookie(cookie, secure=secure, httponly=True, samesite='Lax', path='/')
        return response

    @app.get('/api/books')
    def books():
        with db() as conn:
            rows = conn.execute('SELECT id,title,author,status FROM books WHERE user_id=? ORDER BY id DESC',
                                (g.session['user_id'],)).fetchall()
        return jsonify([dict(row) for row in rows])

    @app.route('/api/books', methods=['POST'])
    @app.route('/api/books/<int:book_id>', methods=['PATCH', 'DELETE'])
    def mutate(book_id=None):
        if book_id is not None and not 1 <= book_id <= 9223372036854775807:
            return error('Book not found.', 404)
        data = request.get_json() if request.method != 'DELETE' else {}
        if not isinstance(data, dict):
            return error('Expected a JSON object.', 400)
        if request.method != 'DELETE' and data.get('status') not in STATUSES:
            return error('Choose a valid reading status.', 400)
        if request.method == 'POST':
            for field in ('title', 'author'):
                if not isinstance(data.get(field), str) or not 1 <= len(data[field].strip()) <= 200:
                    return error('Title and author must contain 1–200 characters.', 400)
        with db() as conn:
            if request.method == 'POST':
                conn.execute('BEGIN IMMEDIATE')
                if conn.execute('SELECT COUNT(*) FROM books WHERE user_id=?', (g.session['user_id'],)).fetchone()[
                    0] >= 1000:
                    return error('Your shelf has reached its 1,000 book limit.', 409)
                cursor = conn.execute('INSERT INTO books(title,author,status,user_id) VALUES(?,?,?,?)',
                                      (data['title'].strip(), data['author'].strip(), data['status'],
                                       g.session['user_id']))
                result, status = {'id': cursor.lastrowid}, 201
            else:
                args = (book_id, g.session['user_id'])
                cursor = conn.execute('DELETE FROM books WHERE id=? AND user_id=?',
                                      args) if request.method == 'DELETE' else conn.execute(
                    'UPDATE books SET status=? WHERE id=? AND user_id=?', (data['status'], *args))
                result, status = ({'ok': True}, 200) if cursor.rowcount else ({'error': 'Book not found.'}, 404)
        return jsonify(result), status

    from backend.accounts import register_accounts
    register_accounts(app, db, error)
    return app
