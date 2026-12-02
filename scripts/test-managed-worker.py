#!/usr/bin/env python3
"""Verify managed-worker refusals and firewall rules with networking disabled.

Build artex-local:worker first. No target connections or real credentials.
Uses a disposable container and never mounts application state.
"""
import json
import os
import secrets
import subprocess
import time


def docker(*args, input=None, check=True):
    return subprocess.run(['docker', *args], input=input, text=True,
                          capture_output=True, check=check, timeout=30)


def main():
    name = 'artex-managed-test-' + secrets.token_hex(5)
    image = os.environ.get('ARTEX_TEST_WORKER_IMAGE', 'artex-local:worker')
    run = secrets.token_hex(16)
    try:
        docker('run', '-d', '--name', name, '--network', 'none',
               '--read-only', '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN',
               '--cap-add', 'SETUID', '--cap-add', 'SETGID', '--cap-add', 'SETPCAP',
               '--security-opt', 'no-new-privileges:true', '--pids-limit', '128',
               '--memory', '1g', '--cpus', '1', '--user', '0:0',
               '--tmpfs', '/workspace:rw,nosuid,nodev,size=16m,uid=10001,gid=10001',
               '--tmpfs', '/tmp:rw,nosuid,nodev,size=16m,uid=10001,gid=10001',
               '-e', 'WORKER_RUN_ID=' + run, '-e', 'WORKER_SESSION=task-999',
               '-e', 'WORKER_ALLOW=93.184.216.34/32',
               '-e', 'WORKER_DENY=169.254.0.0/16', '-e', 'WORKER_DNS=1.1.1.1',
               '-e', 'WORKER_WEB_ONLY=1', '-e', 'WORKER_WEB_PORT=5001', image)
        ready = False
        for _ in range(40):
            result = docker('exec', name, 'test', '-S', '/tmp/artex-tool-worker.sock', check=False)
            if result.returncode == 0:
                ready = True
                break
            time.sleep(0.25)
        assert ready, 'managed worker did not initialize'
        rules = docker('exec', '--user', '0:0', name, 'iptables', '-S', 'OUTPUT').stdout
        target_rules = [line for line in rules.splitlines() if '93.184.216.34/32' in line]
        assert len(target_rules) == 1 and '-p tcp' in target_rules[0] and '--dport 5001' in target_rules[0], 'target port was not restricted'
        assert '-P OUTPUT DROP' in rules, 'default egress policy was weakened'
        print('PASS managed target firewall restricts TCP port 5001; default DROP')
        for tool in ['Bash', 'WebFetch', 'Custom', '__mcp_raw', 'WebsiteRequest']:
            payload = json.dumps({'session': 'task-999', 'run_id': run, 'tool': tool,
                                  'input': {'command': 'touch /workspace/unexpected'}})
            out = docker('exec', '-i', '--user', '0:0', '--workdir', '/', name,
                         '/usr/bin/setpriv', '--reuid=10001', '--regid=10001',
                         '--clear-groups', '--bounding-set=-all', '--inh-caps=-all',
                         '--ambient-caps=-all', '--no-new-privs',
                         '/usr/local/bin/tool-worker', 'call', input=payload)
            response = json.loads(out.stdout)
            assert response.get('error'), tool + ' was not refused'
            print('PASS ' + tool + ' refused without trusted managed dispatch')
        absent = docker('exec', name, 'test', '!', '-e', '/workspace/unexpected', check=False)
        assert absent.returncode == 0, 'raw command executed'
        print('PASS no raw command execution; no target connections (network none)')
    finally:
        docker('rm', '-f', name, check=False)


if __name__ == '__main__':
    main()
