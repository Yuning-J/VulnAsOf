import csv
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from experiments import kev_truth_audit_llm2
from tests.support.annotation_fakes import FIELDS, FakeClient, FakeClock, fixture_row, tool_reply, verdict

FIRST = 'CVE-2026-0003'
SECOND = 'CVE-2026-0001'
USAGE = {'input_tokens': 1_000_000, 'output_tokens': 0}


def packet(text):
    return {'cve': FIRST, 'documents': [{'url': 'https://vendor.test/advisory', 'retrieved_at': '2026-11-28',
                                         'page_characters': len(text), 'excerpted': False, 'text': text}],
            'omitted': []}


class EvidenceAnnotationTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.sheet = root / 'sheet.csv'
        with self.sheet.open('w', encoding='utf-8', newline='') as handle:
            writer = csv.writer(handle)
            writer.writerow(FIELDS)
            writer.writerow(fixture_row('u1', FIRST))
            writer.writerow(fixture_row('u2', SECOND))
        self.guide = root / 'guide.md'
        self.guide.write_text('## Guide\n', encoding='utf-8')
        self.packets = root / 'packets'
        self.packets.mkdir()
        self.destination = root / 'output'

    def write_packet(self, cve, text):
        (self.packets / f'{cve}.json').write_text(json.dumps(packet(text)), encoding='utf-8')

    def annotate(self, client, **options):
        return kev_truth_audit_llm2.annotate(self.sheet, self.guide, self.packets, self.destination, client,
                                           max_cost_usd=options.pop('max_cost_usd', 10), clock=FakeClock(),
                                           **options)

    def sheet_rows(self):
        with (self.destination / 'sheet_model.csv').open(encoding='utf-8', newline='') as handle:
            return list(csv.DictReader(handle))

    def test_annotate_sends_sheet_context_and_packet_without_web_tools(self):
        # Arrange
        self.write_packet(FIRST, 'Vendor advisory text')
        client = FakeClient(tool_reply(verdict('u1')))

        # Act
        self.annotate(client)

        # Assert
        request = client.requests[0]
        context, evidence = request['messages'][0]['content']
        self.assertEqual(json.loads(context['text'])['units'][0]['unit_id'], 'u1')
        self.assertIn('=== Document 1: https://vendor.test/advisory', evidence['text'])
        self.assertIn('Vendor advisory text', evidence['text'])
        self.assertEqual(len(request['tools']), 1)
        self.assertEqual(request['tools'][0]['name'], 'record_verdicts')
        self.assertEqual(request['model'], 'deepseek-v4-pro')

    def test_annotate_leaves_cves_without_packet_blank_and_awaiting_evidence(self):
        # Arrange
        self.write_packet(FIRST, 'Vendor advisory text')

        # Act
        manifest = self.annotate(FakeClient(tool_reply(verdict('u1'))))

        # Assert
        rows = self.sheet_rows()
        self.assertEqual(manifest['status'], 'completed')
        self.assertEqual(manifest['awaiting_evidence'], [SECOND])
        self.assertEqual([rows[0]['affected'], rows[1]['affected']], ['yes', ''])

    def test_resume_with_changed_packet_raises(self):
        # Arrange
        self.write_packet(FIRST, 'Vendor advisory text')
        self.annotate(FakeClient(tool_reply(verdict('u1'))))
        self.write_packet(FIRST, 'Changed advisory text')

        # Act / Assert
        with self.assertRaisesRegex(ValueError, 'evidence packet'):
            self.annotate(FakeClient(), resume=True)

    def test_annotate_stops_at_cost_limit_before_the_next_cve(self):
        # Arrange
        self.write_packet(FIRST, 'Vendor advisory text')
        self.write_packet(SECOND, 'Second advisory text')

        # Act
        manifest = self.annotate(FakeClient(tool_reply(verdict('u1'), usage=USAGE)), max_cost_usd=1)

        # Assert
        self.assertEqual(manifest['status'], 'stopped_at_cost_limit')
        self.assertEqual(list(manifest['cves']), [FIRST])


if __name__ == '__main__':
    unittest.main()
