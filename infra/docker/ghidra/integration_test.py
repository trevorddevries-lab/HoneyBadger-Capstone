"""Run in a disposable Python container on honeypot_network (requires paramiko)."""
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import io
import os
from pathlib import Path
import socket
import threading
import time
from urllib.request import Request, urlopen

import paramiko

CONTENT = Path('/usr/bin/true').read_bytes()
DIGEST = hashlib.sha256(CONTENT).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != '/badger-test':
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Length', str(len(CONTENT)))
        self.end_headers()
        self.wfile.write(CONTENT)


def api(path, method='GET'):
    with urlopen(Request('http://flask_app:9001' + path, method=method), timeout=15) as response:
        return response.read()


def capture(host, upload=False):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    for attempt in range(30):
        try:
            client.connect(host, port=2222, username='root', password='badger-lab-test',
                           look_for_keys=False, allow_agent=False, timeout=5)
            break
        except Exception:
            if attempt == 29:
                raise
            time.sleep(2)
    if upload:
        with client.open_sftp() as sftp:
            sftp.putfo(io.BytesIO(CONTENT), '/tmp/badger-upload')
        client.close()
        return
    address = os.environ.get('TEST_HTTP_HOST', socket.gethostbyname(socket.gethostname()))
    command = (f'wget http://{address}:8080/badger-test -O /tmp/badger-test; '
               'chmod +x /tmp/badger-test; /tmp/badger-test; '
               f'wget http://{address}:8080/missing')
    channel = client.invoke_shell()
    channel.settimeout(45)
    channel.send(command + '\n')
    deadline = time.time() + 35
    output = b''
    while time.time() < deadline:
        if channel.recv_ready():
            output += channel.recv(65536)
            if b'missing' in output and (b'404' in output or b'blocked network' in output):
                break
        time.sleep(0.2)
    print(output.decode(errors='replace')[-1800:], flush=True)
    client.close()


def main():
    server = HTTPServer(('0.0.0.0', 8080), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print('Harmless system true executable SHA-256:', DIGEST, flush=True)
    capture('cowrie_honeypot')
    api('/api/binary/' + DIGEST + '/analyze', 'POST')
    for _ in range(120):
        jobs = json.loads(api('/api/analysis_jobs'))
        job = next((job for job in jobs if job['sha256'] == DIGEST), None)
        if job and job['status'] in ('complete', 'failed', 'skipped'):
            assert job['status'] == 'complete', job
            break
        time.sleep(3)
    else:
        raise AssertionError('Timed out waiting for Ghidra')
    report = api('/binary-analysis?sha256=' + DIGEST).decode()
    assert DIGEST in report and 'ELF' in report
    print('PASS: SSH download -> saved executable -> Ghidra -> Flask report', flush=True)
    created = json.loads(api('/api/cowrie', 'POST'))
    try:
        capture(created['ip'], upload=True)
        print('PASS: dynamically created Cowrie accepts SFTP upload', flush=True)
        for _ in range(20):
            events = json.loads(api('/api/capture_events'))
            if any(e.get('eventid') == 'cowrie.session.file_upload' and e.get('shasum') == DIGEST for e in events):
                break
            time.sleep(1)
        else:
            raise AssertionError('Dynamic sensor upload event missing')
        print('PASS: dynamic sensor upload captured by shared pipeline', flush=True)
    finally:
        api('/api/cowrie/' + created['name'], 'DELETE')
    server.shutdown()


if __name__ == '__main__':
    main()
