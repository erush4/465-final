"""Gateway security regressions in a disposable Compose project. Passing means defenses hold."""
import ipaddress
import json
from pathlib import Path
import subprocess
import urllib.error
import urllib.request

BASE = ['docker', 'compose', '-p', 'margin-gateway-check', '-f', 'compose.yaml', '-f', 'tests/compose.load.yaml']
report = {'passed': False}
OUTPUT = Path('security_review/dos_fix_results.json')


def run(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=180, **kwargs)


def compose(*args, **kwargs):
    return run(*BASE, *args, **kwargs)


def execute(service, source):
    return compose('exec', '-T', service, 'python', '-c', source, capture_output=True, text=True).stdout


try:
    compose('up', '--build', '-d', '--wait', '--wait-timeout', '120')
    execute('backend', '''
import hashlib,time
from backend.server import database,DUMMY_HASH
with database('/data/books.db') as db:
    db.execute('INSERT INTO users(username,password_hash,email) VALUES (?,?,?)',
               ('review-owner',DUMMY_HASH,'owner@example.test'))
    db.execute('INSERT INTO sessions VALUES (?,1,?,?)',
               (hashlib.sha256(b'review-session').hexdigest(),'review-csrf',int(time.time())+3600))
''')
    # Only Caddy mounts this Unix socket in production. Mount a one-shot test client
    # to simulate the trusted edge reporting several real sources, not a public spoof.
    image = compose('images', '-q', 'backend', capture_output=True, text=True).stdout.strip()
    concurrency_probe = r"""
import json,socket

def stalled(count, one_source):
    pending=[];early=[];completed=[]
    try:
        for index in range(count):
            peer=1 if one_source else index//7+1
            conn=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            conn.settimeout(.01)
            conn.connect('/edge/gateway.sock')
            conn.sendall(('POST /api/books HTTP/1.1\r\nHost: localhost:14000\r\n'
                          f'X-Forwarded-For: 198.18.0.{peer}\r\n'
                          'Content-Length: 2\r\nConnection: close\r\n'
                          'Origin: http://localhost:14000\r\nX-Margin-Request: 1\r\n'
                          'Content-Type: application/json\r\n'
                          'Cookie: margin_session=review-session\r\n'
                          'X-CSRF-Token: review-csrf\r\n\r\n').encode())
            try:
                line=conn.recv(1024).split(b'\r\n',1)[0].decode()
                early.append(line)
            except socket.timeout:
                early.append('waiting-for-body')
            pending.append(conn)
        for conn,status in zip(pending,early):
            if status=='waiting-for-body':
                conn.settimeout(5)
                conn.sendall(b'{}')
                completed.append(conn.recv(1024).split(b'\r\n',1)[0].decode())
    finally:
        for conn in pending: conn.close()
    return {'early':early,'completed':completed}
print(json.dumps({'single_source_9':stalled(9,True),'five_sources_32':stalled(32,False)}))
"""
    concurrent_result=run('docker','run','--rm','--network','none',
        '-v','margin-gateway-check_gateway_socket:/edge:ro',image,'python','-c',concurrency_probe,
        capture_output=True,text=True).stdout
    report['global_connection_limit']=json.loads(concurrent_result)
    assert report['global_connection_limit']['single_source_9']['early'].count('waiting-for-body')==8
    assert '429' in report['global_connection_limit']['single_source_9']['early'][-1]
    assert report['global_connection_limit']['five_sources_32']['early'].count('waiting-for-body')==24
    assert sum('429' in value for value in report['global_connection_limit']['five_sources_32']['early'])==8
    source = '''
import http.client,json,socket,time
class UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.sock.connect('/edge/gateway.sock')
def request(path, source='198.51.100.200', method='GET'):
    conn=UnixHTTP('localhost',timeout=5)
    conn.request(method,path,body=b'{}' if method=='POST' else None, headers={
        'Host':'localhost:14000','X-Forwarded-For':source,
        'Cookie':'margin_session=review-session','Origin':'http://localhost:14000',
        'X-Margin-Request':'1','X-CSRF-Token':'review-csrf','Content-Type':'application/json'})
    response=conn.getresponse();status=response.status;response.read();conn.close();return status
result={'owner_before':request('/api/auth/me')}
attack=[];owner=[]
start=time.monotonic()
for index in range(80):
    delay=start+index/16-time.monotonic()
    if delay>0: time.sleep(delay)
    attack.append(request('/api/auth/not-a-route',f'203.0.113.{index%4+1}'))
    if index%8==7: owner.append(request('/api/auth/me'))
result['anonymous_statuses']={str(s):attack.count(s) for s in set(attack)}
result['owner_during_statuses']={str(s):owner.count(s) for s in set(owner)}
# Saturate the real password-work bucket as well; session/logout must stay usable.
password_work=[request('/api/auth/reset-password',f'192.0.2.{index%4+1}',method='POST')
               for index in range(16)]
result['password_work_statuses']={str(s):password_work.count(s) for s in set(password_work)}
result['owner_during_password_work']=request('/api/auth/me')
result['owner_shelf_during']=request('/api/books')
result['owner_logout_during']=request('/api/auth/logout',method='POST')
time.sleep(1.5)
result['owner_after']=request('/api/auth/me')
result['owner_logout_after']=request('/api/auth/logout',method='POST')
print(json.dumps(result))
'''
    output = run('docker', 'run', '--rm', '--network', 'none',
                 '-v', 'margin-gateway-check_gateway_socket:/edge:ro', image, 'python', '-c', source,
                 capture_output=True, text=True).stdout
    report['shared_auth_budget'] = json.loads(output)
    assert report['shared_auth_budget']['owner_before'] == 200
    assert report['shared_auth_budget']['anonymous_statuses'] == {'404': 80}
    assert report['shared_auth_budget']['owner_during_statuses'] == {'200': 10}
    assert report['shared_auth_budget']['password_work_statuses'].get('429', 0) > 0
    assert report['shared_auth_budget']['owner_during_password_work'] == 200
    assert report['shared_auth_budget']['owner_logout_during'] == 200
    assert report['shared_auth_budget']['owner_shelf_during'] == 200
    assert report['shared_auth_budget']['owner_after'] == 401
    assert report['shared_auth_budget']['owner_logout_after'] == 401

    frontend = compose('ps', '-q', 'frontend', capture_output=True, text=True).stdout.strip()
    network = 'margin-gateway-check_default'
    data = json.loads(run('docker', 'network', 'inspect', network, capture_output=True, text=True).stdout)[0]
    old_ip = data['Containers'][frontend]['IPv4Address'].split('/')[0]
    subnet = ipaddress.ip_network(data['IPAM']['Config'][0]['Subnet'])
    new_ip = str(subnet.network_address + 240)
    run('docker', 'network', 'disconnect', network, frontend)
    run('docker', 'network', 'connect', '--ip', new_ip, '--alias', 'frontend', network, frontend)

    def public(path):
        req=urllib.request.Request('http://localhost:14000'+path)
        try:
            response=urllib.request.urlopen(req,timeout=6)
        except urllib.error.HTTPError as error:
            response=error
        with response:
            response.read()
            return response.status

    import time
    # The old address may fail briefly while Docker DNS refreshes. No reload is allowed.
    started = time.monotonic()
    attempts = []
    while time.monotonic() - started < 10:
        attempts.append(public('/api/health'))
        if attempts[-1] == 200:
            break
        time.sleep(.25)
    direct = json.loads(execute('backend', """
import json,urllib.request
req=urllib.request.Request('http://frontend:3000/api/health',headers={'Host':'localhost:14000'})
with urllib.request.urlopen(req,timeout=5) as response: print(json.dumps({'status':response.status}))
"""))
    report['upstream_recovery'] = {'old_ip': old_ip, 'new_ip': new_ip,
        'public_attempts': attempts, 'direct_frontend': direct['status'],
        'elapsed_seconds': round(time.monotonic() - started, 3), 'manual_reload': False}
    assert attempts[-1] == 200 and direct['status'] == 200, report
    report['completed']=True
    report['passed']=True
finally:
    OUTPUT.write_text(json.dumps(report,indent=2)+'\n')
    compose('down','-v','--remove-orphans')
    print(json.dumps(report,indent=2))
