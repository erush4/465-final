"""Durable transactional mail and SMTP delivery. Never log message bodies or tokens."""
import hashlib
import os
import re
import secrets
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import formatdate
from pathlib import Path


MAX_MAIL_ATTEMPTS = 8
MAIL_FAILED = f'(lease_until<=:now AND (attempts>={MAX_MAIL_ATTEMPTS} OR available>=expires))'


def normalize_email(value):
    if not isinstance(value, str) or not value.isascii() or not 3 <= len(value.strip()) <= 254:
        raise ValueError('Enter a valid email address (ASCII addresses supported).')
    value = value.strip().lower()
    if value.count('@') != 1:
        raise ValueError('Enter a valid email address.')
    local, domain = value.split('@')
    if (not re.fullmatch(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}", local)
            or local.startswith('.') or local.endswith('.') or '..' in local
            or '.' not in domain or any(
                not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in domain.split('.'))):
        raise ValueError('Enter a valid email address.')
    return value


def mail_config(config):
    for key, default in {'SMTP_HOST': '127.0.0.1', 'SMTP_PORT': '1025', 'SMTP_TLS': 'none',
                         'SMTP_USER': '', 'SMTP_PASSWORD': '', 'SMTP_PASSWORD_FILE': '',
                         'MAIL_FROM': 'noreply@margin.test'}.items():
        config.setdefault(key, os.environ.get(key, default))
    config['SMTP_PORT'] = int(config['SMTP_PORT'])
    if not 1 <= config['SMTP_PORT'] <= 65535 or config['SMTP_TLS'] not in ('none', 'starttls', 'ssl'):
        raise ValueError('Invalid SMTP port or TLS setting.')
    config['MAIL_FROM'] = normalize_email(config['MAIL_FROM'])
    if config['SMTP_PASSWORD_FILE']:
        config['SMTP_PASSWORD'] = Path(config['SMTP_PASSWORD_FILE']).read_text().rstrip('\r\n')
    if config['APP_ENV'] == 'production' and (
            config['SMTP_TLS'] == 'none' or not config['SMTP_HOST'] or config['MAIL_FROM'].endswith('.test')):
        raise ValueError('Production requires SMTP_HOST, a real MAIL_FROM address, and SMTP_TLS=starttls or ssl.')
    if config['SMTP_USER'] and not config['SMTP_PASSWORD']:
        raise ValueError('SMTP_USER requires SMTP_PASSWORD or SMTP_PASSWORD_FILE.')
    if config['SMTP_USER'] and config['SMTP_TLS'] == 'none':
        raise ValueError('SMTP credentials require TLS.')


def expire_pending(db):
    """Release expired reservations in the caller's write transaction."""
    expired = 'SELECT id FROM users WHERE email_verified=0 AND pending_expires<=?'
    now = int(time.time())
    # Keep historical audit events without retaining deleted identities.
    db.execute(f'UPDATE audit_log SET actor_id=NULL WHERE actor_id IN ({expired})', (now,))
    db.execute(f'UPDATE audit_log SET target_id=NULL WHERE target_id IN ({expired})', (now,))
    db.execute(f'DELETE FROM books WHERE user_id IN ({expired})', (now,))
    db.execute('DELETE FROM users WHERE email_verified=0 AND pending_expires<=?', (now,))


def issue_email(db, config, user, purpose):
    """Must run within the caller's write transaction; returns no bearer secret."""
    now = int(time.time())
    # Anonymous resends must not revoke links already in the owner's inbox.
    if db.execute('SELECT 1 FROM email_tokens WHERE user_id=? AND purpose=? AND expires>?',
                  (user['id'], purpose, now)).fetchone():
        return
    token = secrets.token_urlsafe(32)
    expires = now + (86400 if purpose == 'verify' else 3600)
    if purpose == 'verify' and user['pending_expires'] is not None:
        expires = min(expires, user['pending_expires'])
    db.execute('DELETE FROM email_tokens WHERE user_id=? AND purpose=?', (user['id'], purpose))
    db.execute('DELETE FROM mail_outbox WHERE user_id=? AND purpose=?', (user['id'], purpose))
    db.execute('INSERT INTO email_tokens VALUES (?,?,?,?)',
               (hashlib.sha256(token.encode()).hexdigest(), user['id'], purpose, expires))
    label = 'Verify your email' if purpose == 'verify' else 'Reset your password'
    duration = '24 hours' if purpose == 'verify' else '1 hour'
    # Fragments are never sent in HTTP request targets or referrers.
    url = f"{config['APP_ORIGIN']}/#{purpose}={token}"
    body = (f"{label} for your Margin account ({user['username']}).\n\n{url}\n\n"
            f"This link expires in {duration} and can be used once.\n"
            "If you did not request this email, ignore it. Your password has not been changed.\n")
    db.execute(
        'INSERT INTO mail_outbox(user_id,purpose,recipient,subject,body,available,expires) VALUES (?,?,?,?,?,?,?)',
        (user['id'], purpose, user['email'], f'Margin — {label}', body, now, expires))


def deliver(config, item):
    message = EmailMessage()
    message['From'] = config['MAIL_FROM']
    message['To'] = item['recipient']
    message['Subject'] = item['subject']
    message['Date'] = formatdate(usegmt=True)
    message['Message-ID'] = f"<margin-{item['id']}@{config['MAIL_FROM'].split('@')[1]}>"
    message.set_content(item['body'])
    context = ssl.create_default_context()
    factory = smtplib.SMTP_SSL if config['SMTP_TLS'] == 'ssl' else smtplib.SMTP
    kwargs = {'context': context} if config['SMTP_TLS'] == 'ssl' else {}
    with factory(config['SMTP_HOST'], config['SMTP_PORT'], timeout=15, **kwargs) as smtp:
        if config['SMTP_TLS'] == 'starttls':
            smtp.starttls(context=context)
        if config['SMTP_USER']:
            smtp.login(config['SMTP_USER'], config['SMTP_PASSWORD'])
        smtp.send_message(message)


def process_one(config, connect, send=deliver):
    now = int(time.time())
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        expire_pending(db)
        db.execute('DELETE FROM email_tokens WHERE expires<=?', (now,))
        db.execute('DELETE FROM mail_outbox WHERE expires<=?', (now,))
        item = db.execute(
            'SELECT * FROM mail_outbox WHERE available<=? AND lease_until<=? AND attempts<? ORDER BY id LIMIT 1',
            (now, now, MAX_MAIL_ATTEMPTS)).fetchone()
        if not item:
            return False
        attempt = item['attempts'] + 1
        lease_until = now + 120
        db.execute('UPDATE mail_outbox SET attempts=?,lease_until=? WHERE id=?', (attempt, lease_until, item['id']))
    claim = (item['id'], attempt, lease_until)
    try:
        send(config, item)
    except (OSError, smtplib.SMTPException) as exc:
        # A shorter backoff lets reset mail use all eight attempts within the link's lifetime.
        max_backoff = 900 if item['purpose'] == 'reset' else 3600
        available = int(time.time()) + min(30 * 2 ** item['attempts'], max_backoff)
        # Retain only the exception class, never SMTP responses containing recipient details.
        with connect() as db:
            db.execute('UPDATE mail_outbox SET lease_until=0,available=?,last_error=? '
                       'WHERE id=? AND attempts=? AND lease_until=?', (available, type(exc).__name__, *claim))
    else:
        with connect() as db:
            db.execute('DELETE FROM mail_outbox WHERE id=? AND attempts=? AND lease_until=?', claim)
    return True
