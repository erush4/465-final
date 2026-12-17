"""Run as a separate worker: python -m backend.mailer."""
import logging
import signal
import sqlite3
import time
from pathlib import Path
from backend.mail import process_one
from backend.server import create_app, database


def main():
    app = create_app()
    running = True

    def stop(*_):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    logging.basicConfig(level=logging.INFO)
    while running:
        try:
            worked = process_one(app.config, lambda: database(app.config['DATABASE_PATH']))
            Path('/tmp/margin-mailer-heartbeat').write_text(str(time.time()))
            if worked:
                continue
        except sqlite3.Error:
            logging.exception('Mail queue storage failure')
        time.sleep(2)


if __name__ == '__main__':
    main()
