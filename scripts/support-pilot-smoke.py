#!/usr/bin/env python3
"""Full real Guestpass/OAuth/MCP flow against an adversarial Kubernetes API fixture.
No cloud mutations. Credentials and process logs stay in a private temporary dir.
Run after cargo build -p guestpass and npm ci --ignore-scripts in services/auth.
"""
import argparse, copy, json, os, re, secrets, socket, subprocess, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from urllib.parse import urlsplit

parser = argparse.ArgumentParser()
parser.add_argument('--node', default='node')
parser.add_argument('--scenario', choices=['readiness', 'image-pull'], default='readiness')
parser.add_argument('--binary', default='target/debug/guestpass')
parser.add_argument('--artifacts', help='New private directory to retain non-credential results')
args = parser.parse_args()
repo = Path(__file__).resolve().parents[1]
binary = str((repo / args.binary).resolve())
routes = json.loads((repo / 'scripts/fixtures/pilot-kubernetes.json').read_text())
if args.scenario == 'image-pull':
    pods = routes['/api/v1/namespaces/pilot/pods']['items']
    pods[0]['status']['containerStatuses'][0].update({'ready':True, 'image':'registry.example/acme:v1'})
    failed = copy.deepcopy(pods[0])
    failed['metadata'].update({'name':'acme-pod-new','uid':'pod-new','ownerReferences':[{'kind':'ReplicaSet','name':'acme-rs-new','uid':'rs-new','controller':True}]})
    failed['status'] = {'phase':'Pending','containerStatuses':[{'name':'app','ready':False,'restartCount':0,'image':'registry.example/acme:missing','state':{'waiting':{'reason':'ImagePullBackOff','message':'Failed to pull image registry.example/acme:missing: manifest unknown'}}}]}
    pods.append(failed)
    replicas = routes['/apis/apps/v1/namespaces/pilot/replicasets']['items']
    new = copy.deepcopy(replicas[0]);new['metadata'].update({'name':'acme-rs-new','uid':'rs-new'});replicas.append(new)
    event = routes['/api/v1/namespaces/pilot/events']['items'][0]
    event.update({'reason':'Failed','message':'Failed to pull image registry.example/acme:missing: manifest unknown'})
    event['involvedObject'].update({'name':'acme-pod-new','uid':'pod-new'})
    routes['/api/v1/namespaces/pilot/pods/acme-pod/log'] = 'v1 serving requests; readiness healthy\n'
requests = []
writes = []
class Kubernetes(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_PATCH(self):
        writes.append((self.command, self.path))
        self.send_response(405); self.end_headers()
    do_POST = do_PUT = do_DELETE = do_PATCH
    def do_GET(self):
        assert self.headers.get('Authorization') == 'Bearer fixture-token'
        path = urlsplit(self.path).path
        requests.append(path)
        value = routes.get(path)
        body = (value if isinstance(value, str) else json.dumps(value)).encode()
        self.send_response(404 if value is None else 200)
        self.end_headers(); self.wfile.write(body)

def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0)); return s.getsockname()[1]
def wait(condition, processes, seconds=60):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        assert all(p.poll() is None for p in processes), 'process exited; inspect private process.log'
        if condition(): return
        time.sleep(.2)
    raise AssertionError('timed out')
def healthy(url):
    try:
        with urlopen(url, timeout=2) as r: return r.status == 200
    except Exception: return False

def request(url, data=None, headers=None):
    with urlopen(Request(url, data=json.dumps(data).encode() if data is not None else None,
                         headers={'Content-Type':'application/json', **(headers or {})}), timeout=30) as r:
        return json.load(r), r.headers

with tempfile.TemporaryDirectory(prefix='guestpass-support-pilot-') as temp:
    root = Path(temp)
    def private(name, value):
        path = root / name
        with path.open('x') as f: f.write(value)
        path.chmod(0o600)
        return path
    work = root / 'work'; work.mkdir(mode=0o700)
    env = {**os.environ, 'GUESTPASS_TEST_NODE':args.node, 'GUESTPASS_REMOTE_TEST_DIR':str(root)}
    secret = private('auth-secret', secrets.token_urlsafe(32))
    token = private('k8s-token', 'fixture-token')
    api = ThreadingHTTPServer(('127.0.0.1',0), Kubernetes)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    gateway_port, auth_port, admin_port = port(), port(), port()
    gateway = f'http://127.0.0.1:{gateway_port}'; issuer = f'http://127.0.0.1:{auth_port}'
    processes = []
    log = (root/'process.log').open('w')
    def start(command, extra=None):
        p = subprocess.Popen(command, cwd=repo, env={**env, **(extra or {})}, stdout=log, stderr=log)
        processes.append(p); return p
    def run(command, success=True):
        result = subprocess.run(command, cwd=repo, env=env, capture_output=True, text=True, timeout=60)
        assert (result.returncode == 0) == success, 'command returned unexpected status: ' + result.stderr
        return result.stdout
    control = root/'owner.json'
    def owner(*argv, success=True):
        value = run([binary,'owner','--control-file',str(control),*argv],success)
        return json.loads(value) if success else None
    try:
        profile = private('profile.json',json.dumps({'version':1,'application':'Acme support','namespace':'pilot','deployment':'acme','seconds':300,'allow_logs':True}))
        review = run([binary,'support',str(profile)])
        digest = re.search(r'Profile SHA-256: ([a-f0-9]{64})',review).group(1)
        assert not requests, 'review contacted Kubernetes'
        run([binary,'support',str(profile),'--approve','wrong'],success=False)
        assert not requests, 'wrong approval contacted Kubernetes'
        print('PASS: data-only review and exact-profile approval',flush=True)
        start([args.node, str(repo/'services/auth/server.mjs')],{
            'AUTH_ISSUER':issuer,'GATEWAY_ORIGIN':gateway,'AUTH_SECRET_FILE':str(secret),
            'AUTH_DATABASE':str(root/'auth.sqlite'),'PORT':str(auth_port),'ADMIN_PORT':str(admin_port),'LISTEN_HOST':'127.0.0.1'})
        wait(lambda:healthy(issuer+'/health'),processes)
        start([binary,'gateway','--listen',f'127.0.0.1:{gateway_port}','--public-url',gateway,
               '--auth-issuer',issuer,'--auth-admin-url',f'http://127.0.0.1:{admin_port}','--auth-secret-file',str(secret)])
        wait(lambda:healthy(gateway+'/health'),processes)
        host = start([binary,'support',str(profile),'--approve',digest,'--api-server',f'http://127.0.0.1:{api.server_port}',
                      '--token-file',str(token),'--gateway',gateway,'--work-dir',str(work),'--control-file',str(control)])
        wait(control.exists,processes)
        initial = owner('status'); root_key = initial['root']
        assert len(initial['manifest']['items']) == 4
        owner('invite','--name','Vendor','--all','--depth','1',success=False)
        invite = owner('invite','--name','Vendor support agent','--all','--seconds','240')
        owner('invite','--name','Second guest','--all',success=False)
        claimed, headers = request(gateway+'/guest/claim',{'ticket':invite['ticket']},{'Origin':gateway})
        cookie = headers.get('Set-Cookie').split(';')[0]; connection = claimed['id']
        def state(): return request(gateway+'/guest/state?id='+connection,headers={'Cookie':cookie})[0]
        assert state()['pending'] is True
        try:
            refused, _ = request(gateway+'/guest/call', {'id':connection,'name':'gp1_k8s_list','arguments':{'resource':'pods'}}, {'Origin':gateway,'Cookie':cookie})
            assert refused.get('error') or refused.get('result',{}).get('isError'), 'tool executed before admission'
        except HTTPError as error:
            assert error.code in (400, 403), 'unexpected admission error'
        pending = owner('status')['pending'][0]
        assert pending['holder'] == state()['holder']
        owner('approve',pending['id'],'--holder','incorrect',success=False)
        owner('approve',pending['id'],'--holder',pending['holder'])
        assert state()['pending'] is False
        print('PASS: single guest, no delegation, claim, key comparison and explicit approval',flush=True)
        auth = subprocess.run([args.node,str(repo/'services/auth/test/gateway-flow.mjs')],cwd=repo,
                              env={**env,'AUTH_ISSUER':issuer,'GATEWAY_ORIGIN':gateway,'TEST_CONNECTION':connection,'TEST_COOKIE':cookie},
                              capture_output=True,text=True,timeout=60)
        assert auth.returncode == 0, 'OAuth flow failed: '+auth.stderr
        private('access-token',auth.stdout.strip())
        private('client.json',json.dumps({'resource':gateway+'/mcp','namespace':'pilot','transport':'loopback-pilot','scenario':args.scenario}))
        client = start(['cargo','test','-p','guestpass','--offline','deployed_kubernetes_oauth_client','--','--ignored','--nocapture'])
        wait((root/'client-ready').exists,processes,120)
        observations = json.loads((root/'observations.json').read_text())
        assert observations['deployment']['status']['unavailableReplicas'] == 1
        if args.scenario == 'image-pull':
            by_name = {p['name']:p for p in observations['pods']['items']}
            assert by_name['acme-pod']['containers'][0]['ready'] is True
            assert by_name['acme-pod-new']['containers'][0]['state']['waiting']['reason'] == 'ImagePullBackOff'
            assert 'manifest unknown' in observations['events']['items'][0]['event']['message']
            assert by_name['acme-pod-new']['containers'][0]['image'] == 'registry.example/acme:missing'
            assert by_name['acme-pod-new']['controller']['uid'] == 'rs-new'
            print('PASS: failed image rollout distinguished from healthy old replica; unrestricted write tools unavailable',flush=True)
        else:
            assert '503' in observations['logs']['logs']
        assert not any(p.endswith('/neighbor-pod/log') or p.endswith('/acme-spoof/log') for p in requests)
        assert not writes, 'Kubernetes mutation request reached the API'
        print('PASS: real OAuth + official MCP SDK; application status/events/logs; neighboring workloads and scope overrides refused',flush=True)
        owner('revoke',pending['id'])
        private('owner-revoked','revoked')
        client.wait(timeout=30); assert client.returncode == 0
        assert (root/'revocation-verified').exists()
        owner('stop'); host.wait(timeout=15); assert host.returncode == 0
        evidence = next((work/'.guestpass').glob('sharing-*.json'))
        report = run([binary,'session-report',str(evidence),'--root',root_key])
        assert 'Closing checkpoint: present' in report and 'tool refused or returned an error' in report
        assert 'support_profile' in report and 'revoked' in report
        run([binary,'session-report',str(evidence),'--root','wrong'],success=False)
        print('PASS: same MCP connection/token refused after revocation; closed signed evidence and verified readable report',flush=True)
        if args.artifacts:
            output = Path(args.artifacts); output.mkdir(mode=0o700)
            for name,text in [('review.txt',review),('report.txt',report),('evidence.json',evidence.read_text()),('observations.json',json.dumps(observations,indent=2)),('root-key',root_key)]:
                path = output/name; path.write_text(text); path.chmod(0o600)
            print('Artifacts: '+str(output),flush=True)
    except Exception:
        # Errors never dump logs, which might contain sensitive runtime information.
        if args.artifacts:
            output = Path(args.artifacts); output.mkdir(mode=0o700,exist_ok=True)
            log.flush(); path=output/'process.log';path.write_text((root/'process.log').read_text());path.chmod(0o600)
        raise
    finally:
        for p in reversed(processes):
            if p.poll() is None:
                p.terminate()
                try: p.wait(timeout=10)
                except subprocess.TimeoutExpired: p.kill(); p.wait()
        api.shutdown();log.close()
