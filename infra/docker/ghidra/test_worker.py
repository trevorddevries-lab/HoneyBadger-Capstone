import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import worker


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.output = root / 'output'
        self.logs = root / 'logs'
        for path in (self.output / 'jobs', self.output / 'events', self.logs):
            path.mkdir(parents=True, exist_ok=True)
        for name, value in [('OUTPUT', self.output), ('LOGS', self.logs)]:
            patcher = patch.object(worker, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def sample(self, content):
        path = Path(self.temp.name) / hashlib.sha256(content).hexdigest()
        path.write_bytes(content)
        return path

    def test_scripts_retained_and_not_run_or_retried(self):
        sample = self.sample(b'#!/bin/sh\necho harmless\n')
        with patch.object(worker.subprocess, 'Popen') as process:
            worker.analyze(sample)
            worker.analyze(sample)
            process.assert_not_called()
        self.assertTrue(sample.exists())
        job = json.loads((self.output / 'jobs' / (sample.name + '.json')).read_text())
        self.assertEqual(job['status'], 'skipped')

    def test_corrupt_hash_is_rejected(self):
        sample = self.sample(b'\x7fELFexample')
        sample.write_bytes(b'changed')
        worker.analyze(sample)
        job = json.loads((self.output / 'jobs' / (sample.name + '.json')).read_text())
        self.assertEqual(job['status'], 'failed')

    def test_partial_log_line_then_restart_dedup(self):
        path = self.logs / 'cowrie.json'
        event = {'eventid': 'cowrie.command.input', 'input': './missing'}
        line = json.dumps(event).encode()
        path.write_bytes(line)
        offsets = {}
        worker.ingest_events(offsets)
        self.assertEqual(list((self.output / 'events').iterdir()), [])
        with path.open('ab') as stream:
            stream.write(b'\n')
        worker.ingest_events(offsets)
        worker.ingest_events({})
        events = list((self.output / 'events').glob('*.json'))
        self.assertEqual(len(events), 1)
        self.assertEqual(json.loads(events[0].read_text()), event)

    def test_only_requested_samples_are_analyzed(self):
        requests = Path(self.temp.name) / 'requests'
        requests.mkdir()
        samples = Path(self.temp.name) / 'samples'
        samples.mkdir()
        digest = 'a' * 64
        (samples / digest).write_bytes(b'fixture')
        with patch.object(worker, 'REQUESTS', requests), patch.object(worker, 'SAMPLES', samples), patch.object(worker, 'analyze') as analyze:
            worker.process_requests()
            analyze.assert_not_called()
            (requests / (digest + '.json')).write_text('{}')
            worker.process_requests()
            analyze.assert_called_once_with(samples / digest, retry=True)
            self.assertEqual(list(requests.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
