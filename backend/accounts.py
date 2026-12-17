"""Account lifecycle and privileged operations; all tokens are single use."""
import hashlib
import ipaddress
import re
import secrets
import time

from flask import g, jsonify, request
from werkzeug.security import check_password_hash

from backend.mail import MAIL_FAILED, MAX_MAIL_ATTEMPTS, expire_pending, issue_email, normalize_email
from backend.server import USERNAME, password_hash, validate_password


def audit(db, actor, target, action):
    db.execute('INSERT INTO audit_log(actor_id,target_id,action,created) VALUES (?,?,?,?)',
               (actor, target, action, int(time.time())))


def client_ip():
    """Only our private frontend may supply the client IP header."""
    try:
        return str(ipaddress.ip_address(request.headers.get('X-Margin-Client-IP', request.remote_addr)))
    except ValueError:
        return 'unknown'


def rate_limit(connect, scope, identity, *, per_identity=3, per_ip=20, window=3600,
               global_limit=1000, global_window=None, short_ip_limit=None):
    """Record an admitted attempt or return the minimum wait in seconds."""
    ip = client_ip()
    global_window = global_window or window
    keys = [('ip', ip, per_ip, window), ('global', 'all', global_limit, global_window)]
    if per_identity is not None:
        keys.append(('identity', identity, per_identity, window))
    if short_ip_limit is not None:
        keys.append(('ip', ip, short_ip_limit, global_window))
    entries = [(scope + ':' + label, hashlib.sha256(str(value).encode()).hexdigest(), maximum, duration)
               for label, value, maximum, duration in keys]

    def retry_after(db, now):
        retry = 0
        for label, key, maximum, duration in entries:
            threshold = db.execute(
                'SELECT created FROM auth_limits WHERE scope=? AND identity=? AND created>? '
                'ORDER BY created DESC LIMIT 1 OFFSET ?',
                (label, key, now - duration, maximum - 1)).fetchone()
            if threshold:
                retry = max(retry, threshold['created'] + duration - now)
        return retry

    with connect() as db:
        # WAL readers do not wait for writers. Rejected requests never take a write lock.
        retry = retry_after(db, int(time.time()))
        if retry:
            return retry
        db.execute('BEGIN IMMEDIATE')
        now = int(time.time())
        retry = retry_after(db, now)
        if retry:
            return retry
        db.execute('DELETE FROM auth_limits WHERE created<?', (now - 86400,))
        # Both source windows count the same attempt.
        attempts = {(label, key, now) for label, key, _, _ in entries}
        db.executemany('INSERT INTO auth_limits VALUES (?,?,?)', attempts)
    return 0


def clear_login_limit(db, username):
    """Successful authentication/recovery clears this source's account penalty."""
    identity = hashlib.sha256((client_ip() + ':' + username).encode()).hexdigest()
    db.execute("DELETE FROM auth_limits WHERE scope='login-source:identity' AND identity=?", (identity,))


def register_accounts(app, connect, error):
    def limited(retry):
        response = jsonify(error='Too many requests. Please try again later.')
        response.headers['Retry-After'] = str(retry)
        return response, 429

    def payload():
        data = request.get_json()
        return data if isinstance(data, dict) else {}

    def accepted():
        return jsonify(
            message='If these details match an eligible account, an email will arrive shortly. Check your inbox, or sign in if you already have an account.'), 202

    @app.post('/api/auth/signup')
    def signup():
        data = payload()
        username = data.get('username')
        if not isinstance(username, str) or not USERNAME.fullmatch(username.strip().lower()):
            return error(
                'Choose a username of 3–40 letters, numbers, dots, underscores or hyphens, starting with a letter or number.',
                400)
        username = username.strip().lower()
        try:
            email = normalize_email(data.get('email'))
            password = data.get('password')
            if password is not None and (not isinstance(password, str) or not 12 <= len(password) <= 128):
                raise ValueError('Password must contain 12–128 characters.')
        except ValueError as exc:
            return error(str(exc), 400)
        retry = rate_limit(connect, 'signup', email)
        if retry:
            return limited(retry)
        # The mailbox owner chooses the real password when redeeming the link.
        hashed = '!pending:' + secrets.token_urlsafe(32)
        with connect() as db:
            db.execute('BEGIN IMMEDIATE')
            expire_pending(db)
            if not db.execute('SELECT 1 FROM users WHERE username=? OR email=?', (username, email)).fetchone():
                cursor = db.execute('INSERT INTO users(username,password_hash,email,email_verified,pending_expires) VALUES (?,?,?,0,?)',
                                    (username, hashed, email, int(time.time()) + 86400))
                user = db.execute('SELECT * FROM users WHERE id=?', (cursor.lastrowid,)).fetchone()
                issue_email(db, app.config, user, 'verify')
                audit(db, user['id'], user['id'], 'signup')
        return accepted()

    @app.post('/api/auth/resend-verification')
    @app.post('/api/auth/forgot-password')
    def request_email():
        try:
            email = normalize_email(payload().get('email'))
        except ValueError as exc:
            return error(str(exc), 400)
        purpose = 'verify' if request.path.endswith('resend-verification') else 'reset'
        identity = client_ip() + ':' + email
        if purpose == 'reset':
            # Ten every 36 seconds preserves the hourly ceiling and leaves room for other sources.
            retry = rate_limit(connect, 'email:reset', identity, global_limit=10, global_window=36, short_ip_limit=8)
        else:
            retry = rate_limit(connect, 'email:verify', identity)
        if retry:
            return limited(retry)
        with connect() as db:
            db.execute('BEGIN IMMEDIATE')
            expire_pending(db)
            user = db.execute('SELECT * FROM users WHERE email=? AND disabled=0', (email,)).fetchone()
            if user and bool(user['email_verified']) == (purpose == 'reset'):
                issue_email(db, app.config, user, purpose)
                audit(db, None, user['id'], 'requested-' + purpose)
        return accepted()

    @app.post('/api/auth/verify-email')
    @app.post('/api/auth/reset-password')
    def use_token():
        data = payload()
        purpose = 'verify' if request.path.endswith('verify-email') else 'reset'
        token = data.get('token', '')
        if not isinstance(token, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', token):
            return error('This link is invalid or expired. Request a new email.', 400)
        digest = hashlib.sha256(token.encode()).hexdigest()
        # The indexed lookup lets eligible links use the reserved quota before hashing.
        def eligible(db):
            return db.execute(
                'SELECT t.*,u.email_verified,u.username,u.password_hash FROM email_tokens t '
                'JOIN users u ON u.id=t.user_id WHERE token_hash=? AND purpose=? '
                'AND expires>? AND u.disabled=0 '
                'AND (u.email_verified=1 OR u.pending_expires>?)',
                (digest, purpose, int(time.time()), int(time.time()))).fetchone()

        with connect() as db:
            candidate = eligible(db)
        valid_link = candidate is not None and bool(candidate['email_verified']) == (purpose == 'reset')
        password = data.get('password')
        password_error = None
        if valid_link:
            try:
                validate_password(password)
            except ValueError as exc:
                password_error = str(exc)
        # Password policy errors use the public budget and leave the link's attempts available.
        can_redeem = valid_link and password_error is None
        retry = rate_limit(connect, 'consume:' + purpose, digest, per_identity=5 if password_error is None else None,
                           per_ip=60 if can_redeem else 50, global_limit=1000 if can_redeem else 900)
        if retry:
            return limited(retry)
        if not valid_link:
            return error('This link is invalid or expired. Request a new email.', 400)
        if password_error is not None:
            return error(password_error, 400)
        hashed = password_hash(password)
        with connect() as db:
            db.execute('BEGIN IMMEDIATE')
            expire_pending(db)
            token_row = eligible(db)
            if (not token_row or bool(token_row['email_verified']) != (purpose == 'reset')
                    or token_row['password_hash'] != candidate['password_hash']):
                return error('This link is invalid or expired. Request a new email.', 400)
            user_id = token_row['user_id']
            if purpose == 'verify':
                db.execute('UPDATE users SET email_verified=1,password_hash=?,pending_expires=NULL WHERE id=?',
                           (hashed, user_id))
                db.execute('DELETE FROM sessions WHERE user_id=?', (user_id,))
            else:
                db.execute('UPDATE users SET password_hash=? WHERE id=?', (hashed, user_id))
                db.execute('DELETE FROM sessions WHERE user_id=?', (user_id,))
            db.execute('DELETE FROM email_tokens WHERE user_id=? AND purpose=?', (user_id, purpose))
            db.execute('DELETE FROM mail_outbox WHERE user_id=? AND purpose=?', (user_id, purpose))
            clear_login_limit(db, token_row['username'])
            if purpose == 'reset':
                user = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
                now = int(time.time())
                db.execute(
                    'INSERT INTO mail_outbox(user_id,purpose,recipient,subject,body,available,expires) VALUES (?,?,?,?,?,?,?)',
                    (user_id, 'notice', user['email'], 'Margin — Your password was changed',
                     'Your Margin password was changed and all previous sessions were signed out. If this was not you, contact the site administrator immediately.',
                     now, now + 86400))
            audit(db, user_id, user_id, 'email-verified' if purpose == 'verify' else 'password-reset')
        return jsonify(
            message='Email verified. You can now sign in.' if purpose == 'verify' else 'Password updated. Sign in with your new password.')

    def admin_guard():
        if not g.session['is_admin']:
            return error('Administrator access required.', 403)

    def confirm_admin(data):
        failure = admin_guard()
        if failure:
            return None, failure
        password = data.get('password')
        if not isinstance(password, str) or len(password) > 128:
            return None, error('Confirm your current password.', 403)
        retry = rate_limit(connect, 'admin-confirm', g.session['user_id'], per_identity=30, per_ip=100, window=900)
        if retry:
            return None, limited(retry)
        with connect() as db:
            actor = db.execute('SELECT * FROM users WHERE id=?', (g.session['user_id'],)).fetchone()
        if not check_password_hash(actor['password_hash'], password):
            return None, error('Password confirmation failed.', 403)
        return actor, None

    def actor_valid(db, actor):
        current = db.execute('SELECT * FROM users WHERE id=?', (actor['id'],)).fetchone()
        return current and current['is_admin'] and not current['disabled'] and current['email_verified'] and current[
            'password_hash'] == actor['password_hash']

    @app.get('/api/admin/users')
    def users():
        failure = admin_guard()
        if failure:
            return failure
        try:
            page = max(1, int(request.args.get('page', 1)))
            query = request.args.get('q', '').strip()
            if len(query) > 100 or page > 100000:
                raise ValueError()
        except ValueError:
            return error('Invalid page or search.', 400)
        pattern = '%' + query.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
        where = "username LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\'"
        with connect() as db:
            total = db.execute('SELECT COUNT(*) FROM users WHERE ' + where, (pattern, pattern)).fetchone()[0]
            rows = db.execute(
                'SELECT id,username,email,email_verified,is_admin,disabled,(SELECT COUNT(*) FROM books WHERE user_id=users.id) AS book_count FROM users WHERE ' + where + ' ORDER BY id LIMIT 50 OFFSET ?',
                (pattern, pattern, (page - 1) * 50)).fetchall()
        return jsonify(users=[dict(row) for row in rows], total=total, page=page)

    @app.get('/api/admin/audit')
    def audit_events():
        failure = admin_guard()
        if failure:
            return failure
        with connect() as db:
            rows = db.execute(
                'SELECT a.id,a.action,a.created,u.username AS actor,t.username AS target FROM audit_log a LEFT JOIN users u ON u.id=a.actor_id LEFT JOIN users t ON t.id=a.target_id ORDER BY a.id DESC LIMIT 50').fetchall()
        return jsonify(events=[dict(row) for row in rows])

    @app.get('/api/admin/mail')
    def mail_status():
        failure = admin_guard()
        if failure:
            return failure
        now = int(time.time())
        with connect() as db:
            row = db.execute(
                f'SELECT COUNT(*) AS queued,COALESCE(SUM({MAIL_FAILED}),0) AS failed, '
                f'COALESCE(SUM(attempts>0 AND NOT {MAIL_FAILED}),0) AS retrying '
                'FROM mail_outbox WHERE expires>:now', {'now': now}).fetchone()
        return jsonify(dict(row))

    @app.post('/api/admin/users/<int:user_id>')
    def update_user(user_id):
        if not 1 <= user_id <= 9223372036854775807:
            return error('Account not found.', 404)
        data = payload()
        actor, failure = confirm_admin(data)
        if failure:
            return failure
        action = data.get('action')
        if action not in ('disable', 'enable', 'grant-admin', 'revoke-admin', 'revoke-sessions', 'send-verification',
                          'send-reset'):
            return error('Unknown account action.', 400)
        with connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if not actor_valid(db, actor):
                return error('Please sign in again.', 403)
            target = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
            if not target:
                return error('Account not found.', 404)
            if user_id == actor['id'] and action in ('disable', 'revoke-admin'):
                return error('You cannot disable or demote your own account.', 409)
            if action == 'grant-admin' and (target['disabled'] or not target['email_verified']):
                return error('Only active, verified accounts can become administrators.', 409)
            if action in ('disable', 'enable', 'grant-admin', 'revoke-admin'):
                column = 'disabled' if action in ('disable', 'enable') else 'is_admin'
                value = int(action in ('disable', 'grant-admin'))
                db.execute(f'UPDATE users SET {column}=? WHERE id=?', (value, user_id))
                db.execute('DELETE FROM sessions WHERE user_id=?', (user_id,))
            if action in ('disable', 'revoke-sessions'):
                db.execute('DELETE FROM sessions WHERE user_id=?', (user_id,))
                db.execute('DELETE FROM email_tokens WHERE user_id=?', (user_id,))
                db.execute('DELETE FROM mail_outbox WHERE user_id=?', (user_id,))
            if action in ('send-verification', 'send-reset'):
                purpose = 'verify' if action == 'send-verification' else 'reset'
                if target['disabled'] or not target['email'] or bool(target['email_verified']) != (purpose == 'reset'):
                    return error('This account is not eligible for that email.', 409)
                issue_email(db, app.config, target, purpose)
            audit(db, actor['id'], user_id, action)
        return jsonify(message='Account updated.')

    @app.post('/api/admin/mail/retry')
    def retry_mail():
        actor, failure = confirm_admin(payload())
        if failure:
            return failure
        with connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if not actor_valid(db, actor):
                return error('Please sign in again.', 403)
            db.execute(
                f'UPDATE mail_outbox SET attempts=CASE WHEN attempts>={MAX_MAIL_ATTEMPTS} THEN 0 ELSE attempts END, '
                'available=:now,lease_until=0,last_error=NULL '
                f'WHERE expires>:now AND {MAIL_FAILED}', {'now': int(time.time())})
            audit(db, actor['id'], None, 'retry-failed-mail')
        return jsonify(message='Failed deliveries queued for retry.')
