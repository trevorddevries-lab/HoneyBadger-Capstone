from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from binary_ai import Assessment, BinaryReports, STATIC_LIMITATION, build_evidence

DIGEST = 'a' * 64


class BinaryReportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.service = BinaryReports(root / 'ghidra', root / 'cache')
        self.service.reports.mkdir()
        self.report = {'sha256': DIGEST, 'filename': DIGEST, 'format': 'ELF',
                       'architecture': 'x86:LE:64:default',
                       'strings': ['usage: harmless-test', '<script>alert(1)</script>'],
                       'functions': [{'name': 'main', 'address': '00100000'}]}
        self.write_source()
        assessment = Assessment(summary='Insufficient evidence of malicious behavior.',
                                likely_purpose='Possibly a command-line utility.',
                                threat_level='Unknown', confidence='Low',
                                findings=[{'observation': 'Contains usage text',
                                           'interpretation': 'May provide command-line help.',
                                           'evidence_ids': ['S1']}],
                                recommendations=['Review code in an isolated analysis environment.'],
                                limitations=['Names and strings alone are inconclusive.'])
        self.client = MagicMock()
        self.client.responses.parse.return_value = SimpleNamespace(
            output_parsed=assessment, status='completed')
        self.factory = MagicMock()
        self.factory.return_value.__enter__.return_value = self.client

    def write_source(self):
        (self.service.reports / (DIGEST + '.json')).write_text(json.dumps(self.report))

    def test_generation_persists_per_hash_and_reuses_cache_without_key(self):
        result = self.service.generate(DIGEST, 'test-key', self.factory)
        self.assertEqual(self.service.get(DIGEST), result)
        self.assertEqual(self.service.generate(DIGEST, None, self.factory), result)
        self.client.responses.parse.assert_called_once()
        self.assertIn(STATIC_LIMITATION, result['assessment']['limitations'])
        request = self.client.responses.parse.call_args.kwargs
        self.assertFalse(request['store'])
        self.assertEqual(request['text_format'], Assessment)
        self.assertIn('untrusted data', request['instructions'])
        self.assertIn('<script>', request['input'])

    def test_changed_source_or_model_invalidates_cache(self):
        self.service.generate(DIGEST, 'test-key', self.factory)
        other_model = BinaryReports(self.service.reports, self.service.cache, 'different-model')
        self.assertIsNone(other_model.get(DIGEST))
        self.report['strings'].append('new evidence')
        self.write_source()
        self.assertIsNone(self.service.get(DIGEST))

    def test_unknown_evidence_id_rejected_and_not_cached(self):
        self.client.responses.parse.return_value.output_parsed.findings[0].evidence_ids = ['S99999']
        with self.assertRaisesRegex(ValueError, 'not supplied'):
            self.service.generate(DIGEST, 'test-key', self.factory)
        self.assertIsNone(self.service.get(DIGEST))

    def test_refusal_or_incomplete_output_not_cached(self):
        for status, parsed in [('completed', None), ('incomplete', None)]:
            self.client.responses.parse.return_value = SimpleNamespace(status=status, output_parsed=parsed)
            with self.assertRaisesRegex(ValueError, 'complete binary report'):
                self.service.generate(DIGEST, 'test-key', self.factory)
        self.assertIsNone(self.service.get(DIGEST))

    def test_bad_digest_and_hash_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            self.service.get('../escape')
        self.report['sha256'] = 'b' * 64
        self.write_source()
        with self.assertRaisesRegex(ValueError, 'does not match'):
            self.service.generate(DIGEST, 'test-key', self.factory)
        self.factory.assert_not_called()

    def test_bounded_evidence_keeps_original_citation_ids(self):
        self.report['strings'] = ['x' * 2000] * 1000 + ['https://example.invalid/indicator']
        evidence = build_evidence(self.report, DIGEST)
        self.assertLess(len(json.dumps(evidence)), 32000)
        self.assertTrue(evidence['coverage']['input_truncated'])
        self.assertEqual(evidence['evidence']['S1001'], 'https://example.invalid/indicator')

    def test_simultaneous_requests_generate_once(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(self.service.generate, DIGEST, 'test-key', self.factory) for _ in range(2)]
            self.assertEqual(futures[0].result(), futures[1].result())
        self.client.responses.parse.assert_called_once()

    def test_missing_key_does_not_call_provider(self):
        with self.assertRaisesRegex(RuntimeError, 'not configured'):
            self.service.generate(DIGEST, None, self.factory)
        self.factory.assert_not_called()


class BinaryRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch('docker.from_env'):
            import app
        cls.module = app

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        reports = root / 'ghidra'
        reports.mkdir()
        (reports / (DIGEST + '.json')).write_text(json.dumps(
            {'sha256': DIGEST, 'strings': [], 'functions': []}))
        service = BinaryReports(reports, root / 'cache')
        patcher = patch.object(self.module, 'binary_reports', service)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = self.module.app.test_client()

    def test_get_is_read_only_and_missing_report_is_404(self):
        response = self.client.get('/api/binary/' + DIGEST + '/ai-report')
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.json['report'])
        self.assertEqual(self.client.get('/api/binary/' + 'b' * 64 + '/ai-report').status_code, 404)

    def test_missing_configuration_returns_actionable_error(self):
        with patch.dict('os.environ', {'OPENAI_API_KEY': ''}):
            response = self.client.post('/api/binary/' + DIGEST + '/ai-report')
        self.assertEqual(response.status_code, 503)
        self.assertIn('OPENAI_API_KEY', response.json['error'])

    def test_provider_failure_does_not_disclose_exception(self):
        with patch.object(self.module.binary_reports, 'generate', side_effect=Exception('sensitive provider detail')):
            response = self.client.post('/api/binary/' + DIGEST + '/ai-report')
        self.assertEqual(response.status_code, 502)
        self.assertNotIn('sensitive provider detail', response.text)


if __name__ == '__main__':
    unittest.main()
