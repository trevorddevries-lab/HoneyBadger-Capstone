"""Read-only artifact discovery and explicit Ghidra requests. No AI calls."""
import json
from pathlib import Path
import re


class BinaryLab:
    def __init__(self, samples, reports, requests):
        self.samples, self.reports, self.requests = map(Path, (samples, reports, requests))

    def sample(self, digest):
        if not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise ValueError('Invalid executable SHA-256')
        path = self.samples / digest
        if path.is_symlink() or not path.is_file():
            raise FileNotFoundError('Captured artifact not found')
        return path

    def inventory(self):
        artifacts = []
        for path in self.samples.iterdir():
            if not re.fullmatch(r'[0-9a-f]{64}', path.name) or path.is_symlink() or not path.is_file():
                continue
            stat = path.stat()
            job = {}
            try:
                job = json.loads((self.reports / 'jobs' / (path.name + '.json')).read_text())
            except (OSError, ValueError):
                pass
            ready = (self.reports / (path.name + '.json')).is_file()
            status = job.get('status', 'complete' if ready else 'not_analyzed')
            if (self.requests / (path.name + '.json')).exists() and status != 'running':
                status = 'queued'
            artifacts.append({'sha256': path.name, 'size': stat.st_size,
                              'captured_at': stat.st_mtime, 'status': status,
                              'has_report': ready, 'error': job.get('error')})
        return sorted(artifacts, key=lambda item: item['captured_at'], reverse=True)

    def queue(self, digest):
        self.sample(digest)
        if (self.reports / (digest + '.json')).is_file():
            return 'complete'
        self.requests.mkdir(parents=True, exist_ok=True)
        try:
            with (self.requests / (digest + '.json')).open('x') as stream:
                stream.write('{}')
        except FileExistsError:
            pass
        return 'queued'
