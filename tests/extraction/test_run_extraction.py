from datetime import datetime, timezone
import gzip
import json
from pathlib import Path
import tempfile
import unittest

from experiments.extraction.run_extraction import run_extraction, sha256_file
from support.fake_model_server import FakeModelServer


def fixed_clock():
    return datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)


class RunExtractionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.inputs = self.root / 'inputs.jsonl'
        self.inputs.write_text(
            json.dumps({'cve_id': 'CVE-2024-0001', 'description': 'A remote attacker can run code.'}) + '\n'
            + json.dumps({'cve_id': 'CVE-2024-0002', 'description': 'A local user can read a file.'}) + '\n')
        self.prompt = self.root / 'prompt.txt'
        self.prompt.write_text('Determine the metrics.')
        self.output = self.root / 'run'
        self.waits = []
        self.arguments = ['--base-url', 'http://model.test/v1/', '--model', 'local-model', '--inputs', str(self.inputs),
                          '--prompt', str(self.prompt), '--output-dir', str(self.output), '--concurrency', '1']

    def run_against(self, server, extra_arguments=()):
        return run_extraction(self.arguments + list(extra_arguments), server.open_url, fixed_clock, self.waits.append, {})

    def stored_replies(self):
        replies = []
        for line in (self.output / 'outputs.jsonl').read_text().splitlines():
            replies.append(json.loads(line))
        return replies

    def test_request_carries_the_description_and_never_the_identifier(self):
        server = FakeModelServer('{"AV": {"value": "N", "evidence": "remote"}}')

        self.run_against(server)

        self.assertEqual(len(server.completion_requests), 2)
        for completion_request in server.completion_requests:
            self.assertNotIn('CVE-', json.dumps(completion_request))
            self.assertEqual(completion_request['temperature'], 0)
            self.assertEqual(completion_request['messages'][0], {'role': 'system', 'content': 'Determine the metrics.'})
        self.assertIn('A remote attacker can run code.', server.completion_requests[0]['messages'][1]['content'])

    def test_every_description_gets_a_stored_reply_keyed_by_its_identifier(self):
        server = FakeModelServer('reply text')

        failures = self.run_against(server)

        self.assertEqual(failures, 0)
        replies = self.stored_replies()
        stored_ids = []
        for reply in replies:
            stored_ids.append(reply['cve_id'])
        self.assertEqual(sorted(stored_ids), ['CVE-2024-0001', 'CVE-2024-0002'])
        self.assertEqual(replies[0]['content'], 'reply text')

    def test_rerun_requests_only_descriptions_without_a_stored_reply(self):
        self.run_against(FakeModelServer('first run'))
        with self.inputs.open('a') as inputs_file:
            inputs_file.write(json.dumps({'cve_id': 'CVE-2024-0003', 'description': 'A third flaw.'}) + '\n')
        second_server = FakeModelServer('second run')

        self.run_against(second_server)

        self.assertEqual(len(second_server.completion_requests), 1)
        self.assertEqual(len(self.stored_replies()), 3)

    def test_request_refused_once_is_retried_and_stored(self):
        server = FakeModelServer('reply text', refusals=1)

        failures = self.run_against(server)

        self.assertEqual(failures, 0)
        self.assertEqual(len(self.stored_replies()), 2)
        self.assertEqual(self.waits, [10.0])

    def test_request_refused_on_every_attempt_is_recorded_as_a_failure(self):
        server = FakeModelServer('reply text', refusals=100)

        failures = self.run_against(server, ['--attempts', '2'])

        self.assertEqual(failures, 2)
        self.assertEqual(self.stored_replies(), [])
        failure_lines = (self.output / 'failures.jsonl').read_text().splitlines()
        self.assertEqual(len(failure_lines), 2)
        self.assertIn('connection refused', json.loads(failure_lines[0])['error'])

    def test_manifest_records_the_served_model_and_the_digests_of_prompt_inputs_and_outputs(self):
        server = FakeModelServer('reply text')

        self.run_against(server)

        manifest = json.loads((self.output / 'run_manifest.json').read_text())
        self.assertEqual(manifest['served_models'], ['local-model'])
        self.assertEqual(manifest['base_url'], 'http://model.test/v1')
        self.assertEqual(manifest['prompt_sha256'], sha256_file(self.prompt))
        self.assertEqual(manifest['inputs_sha256'], sha256_file(self.inputs))
        self.assertEqual(manifest['outputs_sha256'], sha256_file(self.output / 'outputs.jsonl'))
        self.assertEqual(manifest['completed_in_this_run'], 2)
        self.assertEqual(manifest['started_at'], '2026-11-21T12:00:00+00:00')

    def test_server_specific_options_are_merged_into_every_request(self):
        server = FakeModelServer('reply text')

        self.run_against(server, ['--extra-body', '{"chat_template_kwargs": {"enable_thinking": false}}', '--no-json-mode'])

        self.assertEqual(server.completion_requests[0]['chat_template_kwargs'], {'enable_thinking': False})
        self.assertNotIn('response_format', server.completion_requests[0])

    def test_gzip_selection_kit_sends_only_model_input_and_keeps_reply_key(self):
        inputs = self.root / 'inputs.jsonl.gz'
        supplied = {'description': 'Acme Widget allows access.', 'affected': [],
                    'candidates': [{'id': 1, 'cpe_name': 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*', 'title': 'Acme Widget'}]}
        with gzip.open(inputs, 'wt') as handle:
            handle.write(json.dumps({'cve_id': 'CVE-2024-0001', 'model_input': supplied, 'private_metadata': 'hidden'}) + '\n')
        arguments = list(self.arguments)
        arguments[arguments.index('--inputs') + 1] = str(inputs)
        server = FakeModelServer('{"answer":"none","selections":[]}')

        failures = run_extraction(arguments, server.open_url, fixed_clock, self.waits.append, {})

        self.assertEqual(failures, 0)
        request = server.completion_requests[0]
        self.assertEqual(json.loads(request['messages'][1]['content']), supplied)
        self.assertNotIn('CVE-', json.dumps(request))
        self.assertNotIn('hidden', json.dumps(request))
        self.assertEqual(self.stored_replies()[0]['cve_id'], 'CVE-2024-0001')

    def test_input_without_text_or_model_fields_fails_before_completion_request(self):
        self.inputs.write_text(json.dumps({'cve_id': 'CVE-2024-0001'}) + '\n')
        server = FakeModelServer('reply')

        with self.assertRaises(KeyError):
            self.run_against(server)

        self.assertEqual(server.completion_requests, [])


if __name__ == '__main__':
    unittest.main()
