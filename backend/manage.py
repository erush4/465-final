"""Operator-only account and storage commands; passwords never enter shell history."""
from contextlib import closing
import argparse
import getpass
import os
import sqlite3
from pathlib import Path
from backend.server import USERNAME, database, initialize, password_hash
from backend.mail import normalize_email


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('create-user', 'reset-password', 'revoke-sessions', 'claim-legacy-books', 'promote-admin',
                 'set-email'):
        command = commands.add_parser(name)
        command.add_argument('username')
        if name == 'create-user':
            command.add_argument('--email')
            command.add_argument('--admin', action='store_true')
        if name == 'set-email':
            command.add_argument('email')
    command = commands.add_parser('backup')
    command.add_argument('destination')
    args = parser.parse_args()
    path = os.environ.get('DATABASE_PATH', 'data/books.db')
    initialize(path)
    if args.command == 'backup':
        destination = Path(args.destination)
        if destination.exists():
            parser.error('Backup destination must not already exist.')
        destination.parent.mkdir(parents=True, exist_ok=True)
        # Restrict the file before SQLite writes password hashes and sessions.
        destination.touch(mode=0o600, exist_ok=False)
        with database(path) as source, closing(sqlite3.connect(destination)) as target:
            source.backup(target)
        print('Backup complete. Store it encrypted and off-host.')
        return
    username = args.username.strip().lower()
    if not USERNAME.fullmatch(username):
        parser.error(
            'Username must be 3–40 lowercase letters, numbers, dots, underscores or hyphens; start with a letter or number.')
    email = getattr(args, 'email', None)
    if email is not None:
        try:
            email = normalize_email(email)
        except ValueError as exc:
            parser.error(str(exc))
    hashed = None
    if args.command in ('create-user', 'reset-password'):
        password = getpass.getpass('Password (12–128 characters): ')
        if password != getpass.getpass('Confirm password: '):
            parser.error('Passwords do not match.')
        try:
            hashed = password_hash(password)
        except ValueError as exc:
            parser.error(str(exc))
    with database(path) as db:
        db.execute('BEGIN IMMEDIATE')
        user = db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
        if args.command == 'create-user':
            if user:
                parser.error('User already exists.')
            if email and db.execute('SELECT 1 FROM users WHERE email=?', (email,)).fetchone():
                parser.error('Email is already assigned.')
            db.execute('INSERT INTO users(username,password_hash,email,is_admin) VALUES (?,?,?,?)',
                       (username, hashed, email, int(args.admin)))
        else:
            if not user:
                parser.error('User not found.')
            if args.command == 'promote-admin':
                if user['disabled'] or not user['email_verified']:
                    parser.error('Only active verified accounts can become administrators.')
                db.execute('UPDATE users SET is_admin=1 WHERE id=?', (user['id'],))
            if args.command == 'set-email':
                if db.execute('SELECT 1 FROM users WHERE email=? AND id<>?', (email, user['id'])).fetchone():
                    parser.error('Email is already assigned.')
                db.execute('UPDATE users SET email=?,email_verified=1 WHERE id=?', (email, user['id']))
            if args.command == 'reset-password':
                db.execute('UPDATE users SET password_hash=? WHERE id=?', (hashed, user['id']))
            if args.command in ('reset-password', 'revoke-sessions', 'set-email', 'promote-admin'):
                db.execute('DELETE FROM sessions WHERE user_id=?', (user['id'],))
                db.execute('DELETE FROM email_tokens WHERE user_id=?', (user['id'],))
                db.execute('DELETE FROM mail_outbox WHERE user_id=?', (user['id'],))
            if args.command == 'claim-legacy-books':
                cursor = db.execute('UPDATE books SET user_id=? WHERE user_id IS NULL', (user['id'],))
                print(f'Assigned {cursor.rowcount} legacy books to {username}.')
        from backend.accounts import audit
        target_id = db.execute('SELECT id FROM users WHERE username=?', (username,)).fetchone()[0]
        audit(db, None, target_id, 'operator-' + args.command)
    print('Done.')


if __name__ == '__main__':
    main()
