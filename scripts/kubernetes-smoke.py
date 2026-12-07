#!/usr/bin/env python3
"""Smoke a disposable, preconfigured Kubernetes namespace and headless sharing.
Requires the sample diagnostic-demo workload, diagnostic RBAC plus optional logs
and API-health roles. Never deploys or modifies Kubernetes resources. Kubernetes
write-denial probes use dryRun=All. Supply restricted service-account credentials.
"""
import argparse
import json
import os
from pathlib import Path
import queue
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

parser = argparse.ArgumentParser()
parser.add_argument('--binary', required=True)
parser.add_argument('--api-server', required=True)
parser.add_argument('--namespace', required=True)
parser.add_argument('--other-namespace', required=True)
parser.add_argument('--token-file', required=True)
parser.add_argument('--ca-file', required=True)
parser.add_argument('--skip-live-logs', action='store_true', help='For clusters unable to schedule the synthetic pod; bounded logs still have unit coverage')
args = parser.parse_args()
binary = str(Path(args.binary).resolve())
connector = [binary, 'k8s-tools', '--namespace', args.namespace, '--api-server', args.api_server,
             '--token-file', str(Path(args.token_file).resolve()), '--ca-file', str(Path(args.ca_file).resolve()),
             '--allow-logs', '--allow-cluster-health']

class MCP:
    def __init__(self, command, stderr, env=None):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=stderr, text=True, env=env)
        self.messages = queue.Queue()
        def reader():
            for line in self.process.stdout:
                self.messages.put(json.loads(line))
            self.messages.put(None)
        threading.Thread(target=reader, daemon=True).start()
        self.sequence = 0
    def request(self, method, params=None):
        self.sequence += 1
        self.process.stdin.write(json.dumps({'jsonrpc': '2.0', 'id': self.sequence, 'method': method, 'params': params or {}}) + '\n')
        self.process.stdin.flush()
        while True:
            message = self.messages.get(timeout=45)
            if message is None:
                raise AssertionError('MCP process exited before replying')
            if message.get('id') == self.sequence:
                return message
    def initialize(self):
        result = self.request('initialize', {'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'guestpass-smoke', 'version': '1'}})
        assert 'result' in result, 'MCP initialization failed'
        self.process.stdin.write(json.dumps({'jsonrpc': '2.0', 'method': 'notifications/initialized'}) + '\n')
        self.process.stdin.flush()
    def call(self, name, arguments):
        return self.request('tools/call', {'name': name, 'arguments': arguments})
    def close(self):
        if self.process.poll() is None:
            self.process.stdin.close()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.terminate()
                self.process.wait(timeout=5)

def output(response):
    assert 'result' in response and not response['result'].get('isError'), 'Expected successful MCP tool result'
    return response['result']['structuredContent']

def refused(response):
    assert 'error' in response or response.get('result', {}).get('isError'), 'Expected refused tool call'

with tempfile.TemporaryDirectory(prefix='guestpass-k8s-') as temp:
    root = Path(temp)
    log = (root / 'process.log').open('w')
    direct = MCP(connector, log)
    host = None
    guest = None
    try:
        direct.initialize()
        tools = direct.request('tools/list')['result']['tools']
        assert {t['name'] for t in tools} == {'k8s_list', 'k8s_get', 'k8s_events', 'k8s_pod_logs', 'k8s_api_health'}
        deployments = output(direct.call('k8s_list', {'resource': 'deployments'}))
        assert any(d['name'] == 'diagnostic-demo' for d in deployments['items'])
        detail = output(direct.call('k8s_get', {'resource': 'deployments', 'name': 'diagnostic-demo'}))
        assert 'spec' not in detail and 'synthetic-do-not-return' not in json.dumps(detail)
        pods = output(direct.call('k8s_list', {'resource': 'pods'}))['items']
        pod = next(p['name'] for p in pods if p['name'].startswith('diagnostic-demo-'))
        if args.skip_live_logs:
            print('SKIP: live pod log contents (synthetic pod cannot schedule)', flush=True)
        else:
            logs = output(direct.call('k8s_pod_logs', {'pod': pod, 'container': 'app'}))
            assert 'synthetic-guestpass-diagnostic' in logs['logs']
            print('PASS: real bounded pod-log retrieval', flush=True)
        assert output(direct.call('k8s_api_health', {}))['ready']
        output(direct.call('k8s_events', {}))
        for tool, arguments in [('k8s_list', {'resource':'secrets'}), ('k8s_list', {'resource':'pods', 'namespace':args.other_namespace}),
                                ('k8s_get', {'resource':'pods', 'name':'../../secrets'}), ('k8s_exec', {'command':'id'}),
                                ('k8s_pod_logs', {'pod':pod, 'follow':True})]:
            refused(direct.call(tool, arguments))
        print('PASS: real Kubernetes status, events and API readiness; scope/exec/path overrides refused', flush=True)
        direct.close()

        token = Path(args.token_file).read_text().strip()
        tls = ssl.create_default_context(cafile=args.ca_file)
        probes = [(f'/api/v1/namespaces/{args.namespace}/secrets', None),
                  (f'/api/v1/namespaces/{args.other_namespace}/pods', None),
                  (f'/api/v1/namespaces/{args.namespace}/configmaps?dryRun=All',
                   {'apiVersion':'v1','kind':'ConfigMap','metadata':{'name':'guestpass-denied'}})]
        for path, data in probes:
            request = urllib.request.Request(args.api_server + path, data=json.dumps(data).encode() if data else None,
                                             headers={'Authorization':'Bearer ' + token, 'Content-Type':'application/json'})
            try:
                urllib.request.urlopen(request, context=tls, timeout=10).close()
                raise AssertionError('RBAC allowed a forbidden operation')
            except urllib.error.HTTPError as error:
                assert error.code == 403, 'Expected Kubernetes RBAC denial'
        print('PASS: real RBAC denies secrets, another namespace, and writes (dry-run probe)', flush=True)

        # Owner host runs as a headless process; identity/invitation credentials
        # are private temporary artifacts and are never printed by this test.
        work = root / 'work'; work.mkdir()
        home = root / 'home'; home.mkdir()
        env = {**os.environ, 'HOME': str(home)}
        config = root / 'upstreams.json'
        config.write_text(json.dumps({'mcpServers': {'kubernetes': {'command': connector[0], 'args': connector[1:], 'tools':['k8s_list', 'k8s_events']}}}))
        control = root / 'owner.json'
        host_command = [binary, 'expose', str(work), '--upstreams', str(config), '--control-file', str(control), '--seconds','300']
        host = subprocess.Popen(host_command, stdout=log, stderr=log, env=env)
        deadline = time.monotonic() + 45
        while not control.exists():
            assert host.poll() is None, 'Headless host exited during startup'
            assert time.monotonic() < deadline, 'Owner control file did not appear'
            time.sleep(0.2)
        assert control.stat().st_mode & 0o077 == 0
        def owner(*command, success=True):
            result = subprocess.run([binary, 'owner', '--control-file', str(control), *command], capture_output=True, text=True, timeout=20, env=env)
            if not success:
                assert result.returncode != 0, 'Owner action unexpectedly succeeded'
                return None
            assert result.returncode == 0, 'Owner action failed'
            return json.loads(result.stdout)
        status = owner('status')
        manifest = status['manifest']['items']
        selected = next(item for item in manifest if item['target'].get('tool') == 'k8s_list')
        root_key = status['root']
        invite = owner('invite', '--name','Support helper', '--items',str(selected['id']), '--seconds','120')
        identity = root / 'guest.key'
        subprocess.run([binary,'identity','--out',str(identity)], capture_output=True, check=True, env=env)
        guest = MCP([binary,'connect',invite['ticket'],'--identity',str(identity)], log, env)
        guest.initialize()
        assert not any(t['name'].startswith('gp') for t in guest.request('tools/list')['result']['tools'])
        pending = owner('status')['pending'][0]
        owner('approve', pending['id'], '--holder','wrong-key', success=False)
        owner('approve', pending['id'], '--holder',pending['holder'])
        offered = guest.request('tools/list')['result']['tools']
        name = next(t['name'] for t in offered if t['name'].endswith('_k8s_list'))
        assert not any(t['name'].endswith('_k8s_events') for t in offered)
        result = output(guest.call(name, {'resource':'deployments'}))
        assert any(d['name'] == 'diagnostic-demo' for d in result['items'])
        refused(guest.call(name, {'resource':'pods', 'namespace':args.other_namespace}))
        owner('revoke', pending['id'])
        refused(guest.call(name, {'resource':'deployments'}))
        guest.close()
        owner('stop')
        host.wait(timeout=15)
        assert not control.exists()
        evidence = next((work / '.guestpass').glob('sharing-*.json'))
        verified = subprocess.run([binary,'verify-session',str(evidence),'--root',root_key],capture_output=True,text=True,env=env)
        assert verified.returncode == 0 and 'Closing checkpoint: present' in verified.stdout, verified.stderr + verified.stdout
        print('PASS: headless invitation, explicit key approval, signed remote MCP call, grant filtering, revocation and sealed evidence', flush=True)
        # VM service managers and Kubernetes stop containers with SIGTERM.
        before = set((work / '.guestpass').glob('sharing-*.json'))
        host = subprocess.Popen(host_command, stdout=log, stderr=log, env=env)
        deadline = time.monotonic() + 45
        while not control.exists():
            assert host.poll() is None and time.monotonic() < deadline
            time.sleep(0.2)
        root_key = owner('status')['root']
        host.terminate()
        host.wait(timeout=15)
        assert host.returncode == 0 and not control.exists()
        evidence = next(iter(set((work / '.guestpass').glob('sharing-*.json')) - before))
        verified = subprocess.run([binary,'verify-session',str(evidence),'--root',root_key],capture_output=True,text=True,env=env)
        assert verified.returncode == 0 and 'Closing checkpoint: present' in verified.stdout
        print('PASS: SIGTERM seals evidence and removes the private owner descriptor', flush=True)
    finally:
        direct.close()
        if guest:
            guest.close()
        if host and host.poll() is None:
            host.terminate()
            host.wait(timeout=15)
        log.close()
