"""Analyze finalized Cowrie artifacts; never execute a captured file."""
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time

SAMPLES = Path(os.getenv('SAMPLE_DIR', '/analysis/samples'))
OUTPUT = Path(os.getenv('OUTPUT_DIR', '/analysis/output'))
LOGS = Path(os.getenv('COWRIE_LOG_DIR', '/analysis/logs'))
REQUESTS = Path(os.getenv('ANALYSIS_REQUEST_DIR', '/analysis/requests'))
SHA = re.compile(r'^[0-9a-f]{64}$')
TIMEOUT = int(os.getenv('ANALYSIS_TIMEOUT', '300'))
MAX_SIZE = int(os.getenv('MAX_SAMPLE_BYTES', str(50 * 1024 * 1024)))


def save(path, data):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(data, ensure_ascii=True), encoding='utf-8')
    temporary.replace(path)


def ingest_events(offsets):
    """Persist commands and transfer outcomes, including attempts with no bytes."""
    for path in LOGS.rglob('*.json*'):
        if not path.is_file() or path.is_symlink():
            continue
        stat = path.stat()
        key = str(path)
        identity, offset = offsets.get(key, (None, 0))
        if identity != stat.st_ino or stat.st_size < offset:
            offset = 0
        with path.open('rb') as stream:
            stream.seek(offset)
            while True:
                start = stream.tell()
                line = stream.readline(1024 * 1024)
                if not line or not line.endswith(b'\n'):
                    stream.seek(start)
                    break
                try:
                    event = json.loads(line)
                    kind = event.get('eventid', '')
                    if kind == 'cowrie.command.input' or 'file_download' in kind or 'file_upload' in kind:
                        digest = hashlib.sha256(line).hexdigest()
                        save(OUTPUT / 'events' / (digest + '.json'), event)
                except (ValueError, AttributeError):
                    pass
            offsets[key] = (stat.st_ino, stream.tell())


def analyze(sample, retry=False):
    digest = sample.name
    status = OUTPUT / 'jobs' / (digest + '.json')
    if status.exists():
        previous = json.loads(status.read_text())
        if previous.get('status') != 'running' and not retry:
            return
    job = {'sha256': digest, 'status': 'running', 'started': time.time()}
    save(status, job)
    try:
        if sample.stat().st_size > MAX_SIZE:
            job.update(status='skipped', error='Sample exceeds size limit')
            return
        with tempfile.TemporaryDirectory(prefix='badger-') as directory:
            # Snapshot the finalized artifact to keep analysis inputs immutable.
            snapshot = Path(directory) / digest
            shutil.copyfile(sample, snapshot)
            if hashlib.sha256(snapshot.read_bytes()).hexdigest() != digest:
                job.update(status='failed', error='Artifact filename/content hash mismatch')
                return
            with snapshot.open('rb') as stream:
                magic = stream.read(4)
            if magic != b'\x7fELF' and not magic.startswith(b'MZ') and magic not in (
                b'\xfe\xed\xfa\xce', b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xcf',
                b'\xcf\xfa\xed\xfe', b'\xca\xfe\xba\xbe'):
                job.update(status='skipped', error='Not a supported native executable (ELF/PE/Mach-O); artifact retained')
                return
            report = Path(directory) / 'report.json'
            launchers = list(Path('/opt/ghidra').glob('*/support/analyzeHeadless'))
            if not launchers:
                raise RuntimeError('Ghidra analyzeHeadless not found')
            command = [str(launchers[0]), directory, 'sample', '-import', str(snapshot),
                       '-scriptPath', '/analysis/scripts', '-postScript',
                       'ExtractAnalysis.java', str(report), '-analysisTimeoutPerFile',
                       str(TIMEOUT - 15), '-deleteProject']
            with (OUTPUT / 'jobs' / (digest + '.log')).open('w') as log:
                process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                                           start_new_session=True)
                try:
                    returncode = process.wait(timeout=TIMEOUT)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                    raise
            if returncode or not report.is_file():
                raise RuntimeError('Ghidra failed; see job log')
            data = json.loads(report.read_text())
            if data.get('sha256') != digest:
                raise RuntimeError('Ghidra report hash mismatch')
            save(OUTPUT / (digest + '.json'), data)
            job.update(status='complete', report=digest + '.json')
    except subprocess.TimeoutExpired:
        job.update(status='failed', error='Analysis timed out')
    except Exception as error:
        job.update(status='failed', error=str(error))
        logging.exception('Analysis failed for %s', digest)
    finally:
        job['finished'] = time.time()
        save(status, job)


def process_requests():
    """Only explicit requests authorize analysis; discovery alone does not."""
    for request in REQUESTS.glob('*.json'):
        digest = request.stem
        if not SHA.fullmatch(digest) or request.is_symlink():
            continue
        sample = SAMPLES / digest
        if sample.is_file() and not sample.is_symlink():
            analyze(sample, retry=True)
        request.unlink(missing_ok=True)


def main():
    logging.basicConfig(level=logging.INFO)
    for path in (OUTPUT, OUTPUT / 'jobs', OUTPUT / 'events', REQUESTS):
        path.mkdir(parents=True, exist_ok=True)
    offsets = {}
    while True:
        try:
            ingest_events(offsets)
            process_requests()
        except Exception:
            logging.exception('Capture scan failed; retrying')
        time.sleep(3)


if __name__ == '__main__':
    main()
