"""Separate final-patch review. Disposable stack, bounded probes, local trusted TLS."""
import hashlib
import ipaddress
import json
from pathlib import Path
import ssl
import subprocess
import time
import urllib.error
import urllib.request

BASE = ['docker', 'compose', '-p', 'margin-final-review', '-f', 'compose.yaml',
        '-f', 'tests/compose.load.yaml', '-f', 'security_review/compose.final-review.yaml']
ORIGIN = 'https://localhost:14443'
report = {'gateway_sha256': hashlib.sha256(Path('deploy/gateway.conf').read_bytes()).hexdigest()}


def run(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=180, **kwargs)


def compose(*args, **kwargs):
    return run(*BASE, *args, **kwargs)


def execute(service, source):
    return compose('exec', '-T', service, 'python', '-c', source, capture_output=True, text=True).stdout


try:
    compose('up', '--build', '-d', '--wait', '--wait-timeout', '120')
    root = compose('exec', '-T', 'caddy', 'cat', '/data/caddy/pki/authorities/local/root.crt',
                   capture_output=True, text=True).stdout
    context = ssl.create_default_context(cadata=root)
    execute('backend', '''
import hashlib,time
from backend.server import database,DUMMY_HASH
with database('/data/books.db') as db:
    for index,name in enumerate(('alice','bob'),1):
        db.execute('INSERT INTO users(username,password_hash,email) VALUES (?,?,?)',
                   (name,DUMMY_HASH,name+'@example.test'))
        db.execute('INSERT INTO sessions VALUES (?,?,?,?)',
                   (hashlib.sha256(('final-'+name).encode()).hexdigest(),index,'csrf-'+name,int(time.time())+3600))
    db.execute('INSERT INTO books(title,author,status,user_id) VALUES (?,?,?,1)',('Private fixture','Test','Reading'))
''')

    def public(path, method='GET', body=None, owner=None, extra=None):
        headers={'Origin':ORIGIN,'X-Margin-Request':'1','Content-Type':'application/json'}
        if owner:
            headers.update({'Cookie':'__Host-margin_session=final-'+owner,'X-CSRF-Token':'csrf-'+owner})
        headers.update(extra or {})
        req=urllib.request.Request(ORIGIN+path,method=method,headers=headers,
                                   data=json.dumps(body).encode() if body is not None else None)
        try:
            response=urllib.request.urlopen(req,context=context,timeout=6)
        except urllib.error.HTTPError as error:
            response=error
        with response:
            text=response.read().decode(errors='replace')
            try: data=json.loads(text)
            except ValueError: data=text[:120]
            return {'status':response.status,'body':data}

    checks = {}
    checks['anonymous_books']=public('/api/books')['status']
    checks['alice_books']=public('/api/books',owner='alice')
    checks['bob_books']=public('/api/books',owner='bob')
    checks['bob_delete_alice_book']=public('/api/books/1','DELETE',owner='bob')['status']
    checks['ordinary_admin']=public('/api/admin/users',owner='alice')['status']
    checks['foreign_origin']=public('/api/books','POST',{},'alice',{'Origin':'https://evil.example'})['status']
    checks['bad_csrf']=public('/api/books','POST',{},'alice',{'X-CSRF-Token':'wrong'})['status']
    assert checks['anonymous_books']==401
    assert checks['alice_books']['status']==200 and checks['alice_books']['body'][0]['title']=='Private fixture'
    assert checks['bob_books']=={'status':200,'body':[]}
    assert checks['bob_delete_alice_book']==404
    assert checks['ordinary_admin']==403 and checks['foreign_origin']==403 and checks['bad_csrf']==403
    report['https_access_controls']=checks

    # Try rotating untrusted forwarding headers through the real TLS/Caddy chain.
    forged=[]
    for index in range(30):
        forged.append(public('/api/auth/me',owner='alice',extra={
            'X-Forwarded-For':f'192.0.2.{index+1}',
            'X-Real-IP':f'192.0.2.{index+1}',
            'X-Margin-Client-IP':f'192.0.2.{index+1}'})['status'])
    report['public_forwarded_header_rotation']={str(s):forged.count(s) for s in set(forged)}
    assert 429 in forged and all(s in (200,429) for s in forged)

    image=compose('images','-q','backend',capture_output=True,text=True).stdout.strip()
    source = r'''
import http.client,json,socket,time
class UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(5);self.sock.connect('/edge/gateway.sock')
def request(path,peer,method='POST'):
    conn=UnixHTTP('localhost',timeout=5)
    conn.request(method,path,body=b'{"email":"invalid"}',headers={
        'Host':'localhost:14443','Origin':'https://localhost:14443','X-Margin-Request':'1',
        'Content-Type':'application/json','X-Forwarded-For':peer})
    response=conn.getresponse();data=response.read();status=response.status;conn.close()
    try: data=json.loads(data)
    except ValueError: data={'non_json':True}
    return status,data
variants=[
 ('canonical','POST','/api/auth/resend-verification'),
 ('encoded_letter','POST','/api/auth/%72esend-verification'),
 ('encoded_slash','POST','/api/auth%2Fresend-verification'),
 ('extra_slash','POST','/api//auth/resend-verification'),
 ('dot_segment','POST','/api/x/../auth/resend-verification'),
 ('query','POST','/api/auth/resend-verification?x=1'),
 ('double_encoded_letter','POST','/api/auth/%2572esend-verification'),
 ('trailing_slash','POST','/api/auth/resend-verification/'),
 ('lowercase_method','post','/api/auth/resend-verification'),
 ('mixedcase_method','PoSt','/api/auth/resend-verification')]
rows=[]
for number,(label,method,path) in enumerate(variants,10):
    statuses=[];validation=0
    for index in range(16):
        status,data=request(path,f'198.18.1.{number}',method)
        statuses.append(status)
        if status==400 and data.get('error')=='Enter a valid email address.':validation+=1
        time.sleep(.005)
    rows.append({'variant':label,'statuses':{str(s):statuses.count(s) for s in set(statuses)},
                 'backend_email_validation':validation})
# Compare a cheap known route with rewrite-phase rejections using fresh sources.
policy={}
for label,path,peer in [('known','/api/health','198.18.2.1'),
                        ('unknown_auth','/api/auth/not-a-route','198.18.2.2')]:
    statuses=[]
    for index in range(80):
        statuses.append(request(path,peer,'GET')[0]);time.sleep(.003)
    policy[label]={str(s):statuses.count(s) for s in set(statuses)}
print(json.dumps({'route_method_variants':rows,'general_rate_policy':policy}))
'''
    observed=json.loads(run('docker','run','--rm','--network','none',
        '-v','margin-final-review_gateway_socket:/edge:ro',image,'python','-c',source,
        capture_output=True,text=True).stdout)
    report.update(observed)
    assert all(not row['backend_email_validation'] or '429' in row['statuses']
               for row in observed['route_method_variants']), observed
    assert observed['general_rate_policy']['known'].get('429',0)>0

    # Confirm the rate-policy observation through the real verified HTTPS listener.
    public_policy = {}
    for label, path in [('known', '/api/health'), ('unknown_auth', '/api/auth/not-a-route')]:
        statuses = []
        for _ in range(80):
            statuses.append(public(path)['status'])
            time.sleep(.005)
        public_policy[label] = {str(code): statuses.count(code) for code in set(statuses)}
    report['public_https_general_rate_policy'] = public_policy
    assert public_policy['known'].get('429', 0) > 0, public_policy
    assert public_policy['unknown_auth'] == {'404': 80}, public_policy

    # Exercise DNS disappearance, not only an immediate IP switch.
    frontend=compose('ps','-q','frontend',capture_output=True,text=True).stdout.strip()
    gateway=compose('ps','-q','gateway',capture_output=True,text=True).stdout.strip()
    network='margin-final-review_default'
    info=json.loads(run('docker','network','inspect',network,capture_output=True,text=True).stdout)[0]
    old=info['Containers'][frontend]['IPv4Address'].split('/')[0]
    new=str(ipaddress.ip_network(info['IPAM']['Config'][0]['Subnet']).network_address+240)
    before=run('docker','inspect','--format','{{.RestartCount}}',gateway,capture_output=True,text=True).stdout.strip()
    run('docker','network','disconnect',network,frontend)
    time.sleep(2)
    outage=public('/api/health')['status']
    assert outage in (502,504),outage
    run('docker','network','connect','--ip',new,'--alias','frontend',network,frontend)
    started=time.monotonic();attempts=[]
    while time.monotonic()-started<12:
        attempts.append(public('/api/health')['status'])
        if attempts[-1]==200:break
        time.sleep(.25)
    after=run('docker','inspect','--format','{{.RestartCount}}',gateway,capture_output=True,text=True).stdout.strip()
    report['dns_disappearance']={'old_ip':old,'new_ip':new,'outage_status':outage,
        'recovery_statuses':attempts,'recovery_seconds':round(time.monotonic()-started,3),
        'gateway_restarts_before':before,'gateway_restarts_after':after}
    assert attempts[-1]==200 and before==after=='0',report['dns_disappearance']
    report['completed']=True
finally:
    Path('security_review/final_gateway_review_results.json').write_text(json.dumps(report,indent=2)+'\n')
    compose('down','-v','--remove-orphans')
    print(json.dumps(report,indent=2))
