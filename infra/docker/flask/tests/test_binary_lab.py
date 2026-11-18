import json
from pathlib import Path
import tempfile
import unittest

from binary_lab import BinaryLab


class ManualLabTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.lab = BinaryLab(root / 'samples', root / 'reports', root / 'requests')
        self.lab.samples.mkdir()
        self.lab.reports.mkdir()
        self.digest = 'a' * 64
        (self.lab.samples / self.digest).write_bytes(b'harmless fixture')

    def test_discovery_does_not_queue_or_analyze(self):
        inventory = self.lab.inventory()
        self.assertEqual(inventory[0]['status'], 'not_analyzed')
        self.assertFalse(self.lab.requests.exists())
        self.assertEqual(list(self.lab.reports.iterdir()), [])

    def test_only_explicit_hash_is_queued_and_duplicates_are_idempotent(self):
        other = 'b' * 64
        (self.lab.samples / other).write_bytes(b'other fixture')
        self.assertEqual(self.lab.queue(self.digest), 'queued')
        self.lab.queue(self.digest)
        self.assertEqual([p.stem for p in self.lab.requests.iterdir()], [self.digest])
        statuses = {item['sha256']: item['status'] for item in self.lab.inventory()}
        self.assertEqual(statuses[other], 'not_analyzed')

    def test_existing_report_reused_without_new_job(self):
        (self.lab.reports / (self.digest + '.json')).write_text(json.dumps({'sha256': self.digest}))
        self.assertEqual(self.lab.queue(self.digest), 'complete')
        self.assertFalse(self.lab.requests.exists())

    def test_unknown_hash_and_path_traversal_cannot_queue(self):
        with self.assertRaises(FileNotFoundError):
            self.lab.queue('b' * 64)
        with self.assertRaises(ValueError):
            self.lab.queue('../escape')
        self.assertFalse(self.lab.requests.exists())
