"""Same-origin frontend and constrained API proxy, served by Gunicorn."""
import os
from threading import BoundedSemaphore
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, Response, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def create_app(config=None):
    app = Flask(__name__, static_folder=None)
    app.config.from_mapping(API_URL=os.environ.get('API_URL', 'http://127.0.0.1:8000'),
                            APP_ORIGIN=os.environ.get('APP_ORIGIN', 'http://localhost:3000'),
                            APP_ENV=os.environ.get('APP_ENV', 'development'),
                            TRUST_GATEWAY=os.environ.get('TRUST_GATEWAY', '0') == '1',
                            MAX_CONTENT_LENGTH=8192)
    if config:
        app.config.update(config)
    origin = urlsplit(app.config['APP_ORIGIN'])
    if not origin.hostname or origin.path or origin.query or origin.fragment:
        raise ValueError('APP_ORIGIN must be an exact origin without a trailing slash.')
    if app.config['APP_ENV'] == 'production' and origin.scheme != 'https':
        raise ValueError('Production requires HTTPS.')
    app.config['TRUSTED_HOSTS'] = [origin.hostname]
    # Enable only behind the gateway, which overwrites forwarded IPs.
    if app.config['TRUST_GATEWAY']:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=0, x_host=0, x_port=0, x_prefix=0)
    proxy_slots = BoundedSemaphore(2)  # Leave frontend threads available for static pages.
    public = Path(__file__).parent / 'public'
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    @app.before_request
    def admit_proxy():
        if request.path.startswith('/api/'):
            if not proxy_slots.acquire(blocking=False):
                response = jsonify(error='Service busy. Please try again shortly.')
                response.headers['Retry-After'] = '1'
                return response, 503
            request.environ['margin.proxy_slot'] = True

    @app.teardown_request
    def release_proxy(_error):
        if request.environ.pop('margin.proxy_slot', False):
            proxy_slots.release()

    @app.errorhandler(HTTPException)
    def http_error(exc):
        return jsonify(error=exc.name), exc.code

    @app.after_request
    def security_headers(response):
        response.headers['Content-Security-Policy'] = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'same-origin'
        response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
        response.headers['Cache-Control'] = 'no-store' if request.path.startswith('/api/') else 'no-cache'
        if origin.scheme == 'https':
            response.headers['Strict-Transport-Security'] = 'max-age=31536000'
        return response

    @app.route('/api/<path:path>', methods=['GET', 'POST', 'PATCH', 'DELETE'])
    def proxy(path):
        # Only fixed API routes can reach the internal upstream. No open proxy.
        import re
        if not re.fullmatch(r'(books(?:/[0-9]+)?|auth/(login|logout|me|signup|resend-verification|verify-email|forgot-password|reset-password)|admin/(users(?:/[0-9]+)?|audit|mail(?:/retry)?)|health)', path):
            return jsonify(error='Not found'), 404
        headers = {key: request.headers[key] for key in ('Content-Type', 'Cookie', 'Origin', 'X-CSRF-Token', 'X-Margin-Request') if key in request.headers}
        headers['X-Margin-Client-IP'] = request.remote_addr
        query = ('?' + request.query_string.decode('ascii')) if request.query_string else ''
        upstream = urllib.request.Request(app.config['API_URL'] + '/api/' + path + query,
                                          data=request.get_data() if request.method != 'GET' else None,
                                          method=request.method, headers=headers)
        try:
            try:
                result = opener.open(upstream, timeout=3)
            except urllib.error.HTTPError as exc:
                result = exc
            with result:
                response = Response(result.read(), status=result.status, content_type='application/json')
                for key in ('Set-Cookie', 'Retry-After'):
                    for value in result.headers.get_all(key, []):
                        response.headers.add(key, value)
                return response
        except (OSError, urllib.error.URLError):
            app.logger.warning('API unavailable')
            return jsonify(error='Service temporarily unavailable. Please try again.'), 502

    @app.get('/')
    def index():
        return send_from_directory(public, 'index.html')

    @app.get('/<path:filename>')
    def asset(filename):
        if filename not in ('app.js', 'style.css', 'favicon.svg', 'favicon.ico'):
            return jsonify(error='Not found'), 404
        return send_from_directory(public, filename)

    return app
