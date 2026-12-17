"""Bounded, disposable Docker load test. Fixed loopback target; never uses live data.

Run from the repository root: .venv/bin/python tests/load.py
At most 720 load requests, 12 workers, 40 scheduled requests/second, plus probes.
"""
import concurrent.futures
from collections import Counter
import json
from pathlib import Path
import secrets
import subprocess
import threading
import time
import urllib.error
import urllib.request

COMPOSE = ['docker', 'compose', '-p', 'margin-load', '-f', 'compose.yaml', '-f', 'tests/compose.load.yaml']
ORIGIN = 'http://localhost:14000'
OUTPUT = Path('security_review/load_results.json')
PASSWORD = 'disposable load test password'


def compose(*args, **kwargs):
    return subprocess.run([*COMPOSE, *args], check=True, timeout=180, **kwargs)


def request(path='/api/health', data=None, extra=None):
    headers = {'Origin': ORIGIN, 'X-Margin-Request': '1', 'Content-Type': 'application/json', **(extra or {})}
    req = urllib.request.Request(ORIGIN + path, headers=headers,
                                 data=json.dumps(data).encode() if data is not None else None)
    start = time.monotonic()
    try:
        try:
            response = urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            response.read()
            return {'status': response.status, 'ms': round(1000 * (time.monotonic() - start), 2)}
    except (OSError, TimeoutError) as error:
        return {'status': 'transport-error', 'error': type(error).__name__,
                'ms': round(1000 * (time.monotonic() - start), 2)}


def summary(rows):
    times = sorted(r['ms'] for r in rows)
    return {'requests': len(rows), 'statuses': dict(Counter(str(r['status']) for r in rows)),
            'p50_ms': times[len(times) // 2], 'p95_ms': times[min(len(times) - 1, int(.95 * len(times)))],
            'max_ms': times[-1]}


def phase(kind):
    def send(index):
        if kind == 'invalid_tokens':
            return request('/api/auth/' + ('verify-email' if index % 2 else 'reset-password'),
                           {'token': secrets.token_urlsafe(32), 'password': PASSWORD},
                           {'X-Forwarded-For': f'192.0.2.{index % 250 + 1}',
                            'X-Margin-Client-IP': f'192.0.2.{index % 250 + 1}'})
        if kind == 'login':
            return request('/api/auth/login', {'username': f'unknown{index}', 'password': PASSWORD})
        return request('/api/books', extra={'Cookie': 'margin_session=load-session'})
    start = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        futures = []
        for index in range(240):
            delay = start + index / 40 - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            futures.append(pool.submit(send, index))
        rows = [future.result() for future in futures]
    result = summary(rows)
    result['duration_seconds'] = round(time.monotonic() - start, 2)
    return result


def states(ids):
    return subprocess.check_output(['docker', 'inspect', '--format',
        '{{.Name}} {{.RestartCount}} {{.State.OOMKilled}} {{.State.Running}}', *ids], text=True, timeout=10).splitlines()


report = {'limits': {'load_requests': 720, 'load_workers': 12, 'scheduled_rps': 40,
                     'legitimate_probes': 100, 'legitimate_probe_interval_seconds': .25,
                     'request_timeout_seconds': 5}, 'phases': {}, 'resource_samples': []}
stop = threading.Event()
monitor = None
owner = None
try:
    compose('up', '--build', '--force-recreate', '-d', '--wait', '--wait-timeout', '120')
    compose('exec', '-T', '-e', 'DOMAIN=books.example.com', 'caddy',
            'caddy', 'validate', '--config', '/etc/caddy/Caddyfile', capture_output=True, text=True)
    compose('exec', '-T', 'backend', 'python', '-c', '''
import hashlib,time
from backend.server import database,password_hash
with database('/data/books.db') as db:
    db.execute('INSERT INTO users(username,password_hash,email) VALUES (?,?,?)',
               ('load-owner',password_hash('disposable load test password'),'owner@example.test'))
    db.execute('INSERT INTO sessions VALUES (?,1,?,?)',
               (hashlib.sha256(b'load-session').hexdigest(),'load-csrf',int(time.time())+3600))
    db.execute('INSERT INTO books(title,author,status,user_id) VALUES (?,?,?,1)',
               ('Load fixture','Test','Reading'))
''', capture_output=True, text=True)
    ids = compose('ps', '-q', capture_output=True, text=True).stdout.split()
    report['before'] = states(ids)
    report['baseline'] = summary([request() for _ in range(10)])

    def sample_resources():
        while not stop.is_set():
            try:
                output = subprocess.check_output(['docker', 'stats', '--no-stream', '--format',
                    '{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}', *ids], text=True, timeout=8)
                report['resource_samples'].append(output.splitlines())
            except (subprocess.SubprocessError, OSError) as error:
                report['resource_samples'].append([type(error).__name__])
            stop.wait(2)

    monitor = threading.Thread(target=sample_resources)
    monitor.start()
    # Real separate source: requests originate inside the backend container and traverse
    # the same TCP gateway/frontend/backend chain as host requests. No spoofed identity.
    owner_code = '''
import json,time,urllib.request,urllib.error
rows=[]
for index in range(100):
    start=time.monotonic()
    req=urllib.request.Request('http://gateway:8080/api/books',headers={
        'Host':'localhost:14000','Cookie':'margin_session=load-session'})
    try:
        try: response=urllib.request.urlopen(req,timeout=5)
        except urllib.error.HTTPError as error: response=error
        with response:
            body=response.read()
            status=response.status
            if status==200 and json.loads(body)[0]['title']!='Load fixture': status='wrong-content'
    except OSError: status='transport-error'
    rows.append({'status':status,'ms':round(1000*(time.monotonic()-start),2)})
    time.sleep(max(0,.25-(time.monotonic()-start)))
print(json.dumps(rows))
'''
    owner = subprocess.Popen([*COMPOSE, 'exec', '-T', 'backend', 'python', '-c', owner_code],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    for kind in ('invalid_tokens', 'login', 'authenticated_reads'):
        report['phases'][kind] = phase(kind)
        print(kind, json.dumps(report['phases'][kind]), flush=True)
    # Let the source bucket drain, then verify ordinary traffic and credentials recover.
    time.sleep(2)
    report['recovery'] = summary([request() for _ in range(10)])
    report['recovery_login'] = request('/api/auth/login', {'username': 'load-owner', 'password': PASSWORD})
    stdout, stderr = owner.communicate(timeout=35)
    if owner.returncode:
        raise RuntimeError('Legitimate probe failed: ' + stderr[-1000:])
    report['legitimate_shelf'] = summary(json.loads(stdout))
    report['after'] = states(ids)
    assert report['baseline']['statuses'] == {'200': 10}, report['baseline']
    for result in report['phases'].values():
        assert all(key in ('200', '400', '401', '429') for key in result['statuses']), result
        assert result['statuses'].get('429', 0) > 0, result
    assert report['legitimate_shelf']['statuses'] == {'200': 100}, report['legitimate_shelf']
    assert report['legitimate_shelf']['p95_ms'] < 1000, report['legitimate_shelf']
    assert report['recovery']['statuses'] == {'200': 10}, report['recovery']
    assert report['recovery_login']['status'] == 200, report['recovery_login']
    assert report['before'] == report['after'], report['after']
    assert all(line.endswith(' 0 false true') for line in report['after']), report['after']
    report['passed'] = True
except BaseException as error:
    report['passed'] = False
    report['failure'] = str(error)
    try:
        report['logs'] = compose('logs', '--tail', '20', capture_output=True, text=True).stdout
    except Exception:
        pass
    raise
finally:
    stop.set()
    if monitor:
        monitor.join(timeout=10)
    if owner and owner.poll() is None:
        owner.terminate()
        owner.communicate(timeout=10)
    OUTPUT.parent.mkdir(exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2) + '\n')
    compose('down', '-v', '--remove-orphans')
    print('Results:', OUTPUT)
