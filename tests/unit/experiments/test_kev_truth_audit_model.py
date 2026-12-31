import csv
from datetime import timedelta
from decimal import Decimal
from hashlib import sha256
import json
from operator import itemgetter
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from experiments import kev_truth_audit_model
from experiments.kev_truth_audit_score import read_verdicts
from tests.support.annotation_fakes import (FIELDS, START, FakeClient, FakeClock, FakeMessage, fixture_row,
                                            tool_reply, verdict)


FIRST = 'CVE-2026-0003'
SECOND = 'CVE-2026-0001'
THIRD = 'CVE-2026-0002'
GUIDE = '## Annotation guide\r\nCheck the original advisory and cite your source.\r\n'
IDENTITY_FIELDS = ('unit_id', 'cve', 'part', 'vendor', 'product')
ANNOTATION_FIELDS = ('affected', 'evidence_url', 'affected_versions', 'notes')
USAGE = {'input_tokens': 10, 'output_tokens': 3, 'cache_creation_input_tokens': 100,
         'cache_read_input_tokens': 200, 'server_tool_use': {'web_search_requests': 2, 'web_fetch_requests': 3}}


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


class ModelAnnotationTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.sheet = root / 'blinded.csv'
        self.guide = root / 'guide.md'
        self.guide.write_bytes(GUIDE.encode('utf-8'))
        self.destination = root / 'output'
        self.model_sheet = self.destination / 'sheet_model.csv'
        self.manifest = self.destination / 'manifest.json'
        self.clock = FakeClock()

    def write_sheet(self, *, third=False, unequal=False):
        affected = json.dumps([{'versions': ['1.' + '0' * 140_000]}]) if unequal else '[]'
        with self.sheet.open('w', encoding='utf-8', newline='') as handle:
            writer = csv.writer(handle)
            writer.writerow(FIELDS)
            writer.writerow(fixture_row('u1', FIRST, affected=affected))
            writer.writerow(fixture_row('u2', SECOND))
            writer.writerow(fixture_row('u3', FIRST, affected='["different"]' if unequal else affected))
            if third:
                writer.writerow(fixture_row('u4', THIRD))
        return affected

    def annotate(self, client, *, max_cost_usd=1, **options):
        return kev_truth_audit_model.annotate(self.sheet, self.guide, self.destination, client,
                                            max_cost_usd=max_cost_usd, clock=self.clock, **options)

    def transcript(self, cve=FIRST):
        return read_json(self.destination / 'transcripts' / f'{cve}.json')

    def rows(self, path):
        with path.open(encoding='utf-8-sig', newline='') as handle:
            return list(csv.DictReader(handle))

    def assert_blank(self, row):
        for field in ANNOTATION_FIELDS:
            self.assertEqual(row[field], '')

    def test_prompt_and_request_contain_only_allowlisted_context_and_exact_settings(self):
        self.write_sheet()
        client = FakeClient(tool_reply(verdict('u3'), verdict('u1')), tool_reply(verdict('u2')))

        self.annotate(client)

        request = client.requests[0]
        self.assertTrue(request['system'].endswith(GUIDE))
        self.assertEqual(len(request['messages']), 1)
        self.assertEqual(request['messages'][0]['role'], 'user')
        for forbidden in ('key', 'tier', 'in_nvd_truth', 'admitted'):
            self.assertNotIn(forbidden, request['system'] + request['messages'][0]['content'])
        payload = json.loads(request['messages'][0]['content'])
        self.assertEqual(payload, {
            'cve': FIRST, 'description': 'Product advisory, including cafés\nAdditional detail.',
            'reference_urls': '["https://vendor.test/advisory"]', 'cna_adp_affected_entries': '[]',
            'units': [
                {'unit_id': 'u1', 'part': 'a', 'vendor': 'Véndor, Inc.', 'product': 'product u1',
                 'cpe_title': 'Product "u1"'},
                {'unit_id': 'u3', 'part': 'a', 'vendor': 'Véndor, Inc.', 'product': 'product u3',
                 'cpe_title': 'Product "u3"'},
            ],
        })
        self.assertEqual(json.loads(client.requests[1]['messages'][0]['content'])['cve'], SECOND)
        self.assertEqual(set(request), {'model', 'max_tokens', 'system', 'messages', 'tools', 'output_config',
                                        'betas', 'fallbacks'})
        self.assertEqual(request['model'], 'claude-opus-5-5')
        self.assertEqual(request['max_tokens'], 64000)
        self.assertEqual(request['output_config'], {'effort': 'high'})
        self.assertEqual(request['betas'], ['server-side-fallback-2026-07-01'])
        self.assertEqual(request['fallbacks'], 'default')
        search, fetch, tool = request['tools']
        self.assertEqual(search, {'type': 'web_search_20260209', 'name': 'web_search', 'max_uses': 8})
        self.assertEqual(fetch, {'type': 'web_fetch_20260209', 'name': 'web_fetch', 'max_uses': 12})
        self.assertEqual(tool['name'], 'record_verdicts')
        self.assertIs(tool['strict'], True)
        schema = tool['input_schema']
        self.assertEqual(schema['required'], ['verdicts'])
        self.assertIs(schema['additionalProperties'], False)
        items = schema['properties']['verdicts']['items']
        self.assertEqual(items['required'], ['unit_id', *ANNOTATION_FIELDS])
        self.assertIs(items['additionalProperties'], False)
        self.assertEqual(items['properties']['unit_id']['enum'], ['u1', 'u3'])
        self.assertEqual(items['properties']['affected']['enum'], ['yes', 'no', 'unclear'])

    def test_differing_context_stays_on_each_unit_without_truncation(self):
        affected = self.write_sheet(unequal=True)
        client = FakeClient(tool_reply(verdict('u1'), verdict('u3')))

        self.annotate(client, limit=1)

        payload = json.loads(client.requests[0]['messages'][0]['content'])
        self.assertEqual(set(payload), {'cve', 'units'})
        first, last = payload['units']
        self.assertEqual(first['cna_adp_affected_entries'], affected)
        self.assertEqual(last['cna_adp_affected_entries'], '["different"]')
        self.assertEqual(first['description'], last['description'])
        self.assertEqual(first['reference_urls'], last['reference_urls'])

    def test_success_preserves_csv_bytes_and_sheet_order(self):
        original = (
            '\ufeffunit_id,cve,part,vendor,product,cpe_title,description,reference_urls,cna_adp_affected_entries,'
            'affected,evidence_url,affected_versions,notes,other\r\n'
            'u1,CVE-2026-0003,a,"Véndor",p1,"P1","Line 1\r\nLine 2",[],[],stale,,,"old","keep"\r\n'
            'u2,CVE-2026-0001,a,"Véndor",p2,"P2",desc,[],[],,,,,"keep"\n'
            'u3,CVE-2026-0003,a,"Véndor",p3,"P3","Line 1\r\nLine 2",[],[],,,,,"keep"'
        )
        self.sheet.write_bytes(original.encode('utf-8'))
        client = FakeClient(tool_reply(verdict('u3', affected='no'), verdict('u1', notes=' Aliased, "legacy"\nEdition ')),
                            tool_reply(verdict('u2', affected='unclear')))

        self.annotate(client)

        expected = original.replace('stale,,,"old"',
                                    'yes,https://vendor.test/advisory,1.0,"Aliased, ""legacy""\nEdition"')
        expected = expected.replace('desc,[],[],,,,,', 'desc,[],[],unclear,https://vendor.test/advisory,1.0,,')
        expected = expected.replace('Line 2",[],[],,,,,', 'Line 2",[],[],no,https://vendor.test/advisory,1.0,,')
        self.assertEqual(self.model_sheet.read_bytes(), expected.encode('utf-8'))

    def test_pause_turn_sends_the_assistant_content_and_records_every_turn(self):
        self.write_sheet()
        content = [{'type': 'server_tool_use', 'id': 'srv-1', 'name': 'web_fetch',
                    'input': {'url': 'https://vendor.test/advisory'}}]
        pause = FakeMessage('pause_turn', content=content, request_id='req-pause', usage=USAGE)
        success = tool_reply(verdict('u1'), verdict('u3'), usage={'output_tokens': 2}, model='fake-fallback')
        client = FakeClient(pause, success)

        self.annotate(client, limit=1)

        first, second = client.requests
        self.assertEqual(second['messages'], [*first['messages'], {'role': 'assistant', 'content': pause.content}])
        turns = self.transcript()['turns']
        self.assertEqual(turns[0]['request'], first)
        self.assertEqual(turns[0]['response'], pause.to_dict(mode='json'))
        self.assertEqual(turns[1]['request']['messages'][1]['content'], content)
        self.assertEqual(turns[1]['response'], success.to_dict(mode='json'))
        self.assertEqual(turns[1]['served_model'], 'fake-fallback')
        manifest = read_json(self.manifest)
        summary = manifest['cves'][FIRST]
        self.assertEqual(summary['request_ids'], ['req-pause', 'req-tool'])
        self.assertEqual(summary['served_models'], ['fake-served-model', 'fake-fallback'])
        self.assertEqual(summary['usage'], {**USAGE, 'output_tokens': 5})
        self.assertEqual(summary['estimated_cost_usd'], 0.02068)
        self.assertEqual(manifest['usage'], summary['usage'])
        self.assertEqual(manifest['sdk_version'], 'fake')
        self.assertEqual(manifest['started_at'], START.isoformat())
        self.assertEqual(manifest['finished_at'], (START + timedelta(seconds=1)).isoformat())
        self.assertEqual(manifest['sheet_sha256'], sha256(self.sheet.read_bytes()).hexdigest())
        self.assertEqual(manifest['guide_sha256'], sha256(GUIDE.encode('utf-8')).hexdigest())
        self.assertEqual(manifest['prompt_sha256'], sha256(first['system'].encode('utf-8')).hexdigest())

    def test_five_pause_continuations_are_allowed(self):
        self.write_sheet()
        pause = FakeMessage('pause_turn')
        client = FakeClient(pause, pause, pause, pause, pause, pause, tool_reply(verdict('u2')))

        manifest = self.annotate(client)

        self.assertEqual(len(self.transcript()['turns']), 6)
        self.assertEqual(manifest['cves'][FIRST]['reason'], 'continuations_exhausted')
        self.assertEqual(manifest['cves'][SECOND]['status'], 'completed')

    def test_invalid_verdict_replies_get_a_tool_error_and_can_recover(self):
        self.write_sheet()
        invalid = tool_reply(verdict('u1'))
        client = FakeClient(invalid, tool_reply(verdict('u3'), verdict('u1')))

        manifest = self.annotate(client, limit=1)

        original, assistant, feedback = client.requests[1]['messages']
        self.assertEqual(original, client.requests[0]['messages'][0])
        self.assertEqual(assistant, {'role': 'assistant', 'content': invalid.content})
        self.assertEqual(feedback, {'role': 'user', 'content': [
            {'type': 'tool_result', 'tool_use_id': 'tool-verdicts', 'is_error': True,
             'content': 'Provide a verdict for every expected unit_id'}]})
        self.assertEqual(manifest['cves'][FIRST]['status'], 'completed')

    def test_exhausting_retries_leaves_every_unit_of_the_cve_blank(self):
        self.write_sheet()
        duplicate = tool_reply(verdict('u1'), verdict('u1'), usage={'input_tokens': 5})
        unexpected = tool_reply(verdict('u1'), verdict('u9'), usage={'input_tokens': 5})
        invalid = tool_reply(verdict('u1'), verdict('u3', evidence_url='file:///advisory'), usage={'input_tokens': 5})
        client = FakeClient(duplicate, unexpected, invalid, tool_reply(verdict('u2')))

        manifest = self.annotate(client)

        self.assertEqual(manifest['cves'][FIRST]['status'], 'failed')
        self.assertEqual(manifest['cves'][FIRST]['reason'], 'retries_exhausted')
        self.assertEqual(manifest['cves'][FIRST]['usage'], {'input_tokens': 15})
        self.assertEqual(self.transcript()['verdicts'], {})
        self.assertEqual(len(self.transcript()['turns']), 3)
        first, second, last = self.rows(self.model_sheet)
        self.assert_blank(first)
        self.assert_blank(last)
        self.assertEqual(second['affected'], 'yes')

    def test_end_turn_reminds_the_model_to_use_the_tool(self):
        self.write_sheet()
        text = FakeMessage('end_turn', content=[{'type': 'text', 'text': 'I found the advisory.'}])
        client = FakeClient(text, tool_reply(verdict('u1'), verdict('u3')))

        manifest = self.annotate(client, limit=1)

        _, assistant, feedback = client.requests[1]['messages']
        self.assertEqual(assistant, {'role': 'assistant', 'content': text.content})
        self.assertEqual(feedback['role'], 'user')
        self.assertIn('Call record_verdicts now', feedback['content'])
        self.assertEqual(manifest['cves'][FIRST]['status'], 'completed')

    def test_refusal_and_max_tokens_fail_independently_and_run_continues(self):
        self.write_sheet(third=True)
        client = FakeClient(FakeMessage('refusal'), FakeMessage('max_tokens'), tool_reply(verdict('u4')))

        manifest = self.annotate(client)

        self.assertEqual(manifest['cves'][FIRST]['status'], 'failed')
        self.assertEqual(manifest['cves'][FIRST]['reason'], 'refusal')
        self.assertEqual(manifest['cves'][SECOND]['status'], 'failed')
        self.assertEqual(manifest['cves'][SECOND]['reason'], 'max_tokens')
        self.assertEqual(manifest['cves'][THIRD]['status'], 'completed')
        first, second, last, third = self.rows(self.model_sheet)
        for row in (first, second, last):
            self.assert_blank(row)
        self.assertEqual(third['affected'], 'yes')

    def test_cost_limit_stops_before_the_next_cve_at_the_exact_threshold(self):
        self.write_sheet()
        client = FakeClient(tool_reply(verdict('u1'), verdict('u3'), usage=USAGE))

        manifest = self.annotate(client, max_cost_usd=Decimal('0.02064'))

        self.assertEqual(manifest['status'], 'stopped_at_cost_limit')
        self.assertEqual(manifest['estimated_cost_usd'], 0.02064)
        self.assertEqual(len(client.requests), 1)
        self.assert_blank(self.rows(self.model_sheet)[1])

    def test_limit_counts_cves_including_failures(self):
        self.write_sheet(third=True)
        client = FakeClient(tool_reply(verdict('u1'), verdict('u3')), FakeMessage('refusal'))

        manifest = self.annotate(client, limit=2)

        self.assertEqual(manifest['status'], 'stopped_at_limit')
        self.assertEqual(list(manifest['cves']), [FIRST, SECOND])
        self.assertEqual(len(client.requests), 2)
        self.assert_blank(self.rows(self.model_sheet)[3])

    def test_resume_skips_existing_transcripts_and_restores_outputs(self):
        self.write_sheet(third=True)
        client = FakeClient(tool_reply(verdict('u1'), verdict('u3'), usage=USAGE), FakeMessage('refusal'))
        initial = self.annotate(client, limit=2)
        transcripts = self.destination / 'transcripts'
        first_path, second_path = transcripts / f'{FIRST}.json', transcripts / f'{SECOND}.json'
        first, second = first_path.read_bytes(), second_path.read_bytes()
        self.model_sheet.unlink()
        self.manifest.write_text(json.dumps({**initial, 'cves': {}, 'usage': {}}), encoding='utf-8')
        fresh = FakeClient(tool_reply(verdict('u4')))

        manifest = self.annotate(fresh, resume=True)

        self.assertEqual(list(manifest['cves']), [FIRST, SECOND, THIRD])
        self.assertEqual(manifest['estimated_cost_usd'], initial['estimated_cost_usd'])
        self.assertEqual(manifest['started_at'], initial['started_at'])
        self.assertEqual(manifest['status'], 'completed')
        self.assertEqual(first_path.read_bytes(), first)
        self.assertEqual(second_path.read_bytes(), second)
        self.assertEqual(len(fresh.requests), 1)
        self.assertEqual(json.loads(fresh.requests[0]['messages'][0]['content'])['cve'], THIRD)
        self.assertEqual(list(map(itemgetter('affected'), self.rows(self.model_sheet))), ['yes', '', 'yes', 'yes'])

    def test_resume_applies_existing_cost_before_making_any_requests(self):
        self.write_sheet()
        self.annotate(FakeClient(tool_reply(verdict('u1'), verdict('u3'), usage=USAGE)), limit=1)
        fresh = FakeClient()

        manifest = self.annotate(fresh, resume=True, max_cost_usd=Decimal('0.02064'))

        self.assertEqual(manifest['status'], 'stopped_at_cost_limit')
        self.assertEqual(fresh.requests, [])

    def test_resume_refuses_a_changed_guide(self):
        self.write_sheet()
        self.annotate(FakeClient(), limit=0)
        self.guide.write_text('Revised guide', encoding='utf-8')

        with self.assertRaisesRegex(ValueError, 'Cannot resume'):
            self.annotate(FakeClient(), resume=True)

    def test_resume_refuses_changed_prompt_model_sheet_or_settings(self):
        self.write_sheet()
        initial = self.annotate(FakeClient(), limit=0)
        for field in ('prompt_sha256', 'model', 'sheet_sha256', 'settings'):
            with self.subTest(field=field):
                self.manifest.write_text(json.dumps({**initial, field: 'different'}), encoding='utf-8')
                with self.assertRaisesRegex(ValueError, field):
                    self.annotate(FakeClient(), resume=True)

    def test_existing_destination_requires_resume(self):
        self.write_sheet()
        self.destination.mkdir()
        with self.assertRaises(FileExistsError):
            self.annotate(FakeClient())
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_interrupted_run_leaves_a_readable_partial_sheet(self):
        self.write_sheet()
        client = FakeClient(tool_reply(verdict('u1'), verdict('u3')), KeyboardInterrupt())

        with self.assertRaises(KeyboardInterrupt):
            self.annotate(client)

        self.assertEqual(list(map(itemgetter('affected'), self.rows(self.model_sheet))), ['yes', '', 'yes'])
        self.assertEqual(list(read_json(self.manifest)['cves']), [FIRST])

    def test_completed_sheet_is_accepted_by_scorer_with_synthetic_identities(self):
        self.write_sheet(third=True)
        client = FakeClient(tool_reply(verdict('u1'), verdict('u3', affected='no')), tool_reply(verdict('u2')),
                            tool_reply(verdict('u4', affected='unclear')))
        identities = {}
        for row in self.rows(self.sheet):
            identity = {}
            for field in IDENTITY_FIELDS:
                identity[field] = row[field]
            identities[row['unit_id']] = identity

        self.annotate(client)

        scored = read_verdicts(self.model_sheet, identities)
        self.assertEqual(list(scored), ['u1', 'u2', 'u3', 'u4'])
        self.assertEqual(list(map(itemgetter('affected'), scored.values())), ['yes', 'yes', 'no', 'unclear'])
