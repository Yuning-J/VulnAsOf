import csv
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from experiments import kev_truth_audit_evidence
from tests.support.annotation_fakes import FIELDS, fixture_row

CVE = 'CVE-2026-0003'


def fetch_block(url, data, *, source_type='text', media_type='text/plain'):
    return {'type': 'web_fetch_tool_result', 'tool_use_id': 'fetch',
            'content': {'type': 'web_fetch_result', 'url': url, 'retrieved_at': '2026-11-28T12:00:00+00:00',
                        'content': {'type': 'document', 'source': {'type': source_type, 'media_type': media_type,
                                                                   'data': data}}}}


def failed_fetch(url):
    return {'type': 'web_fetch_tool_result', 'tool_use_id': 'fetch',
            'content': {'type': 'web_fetch_tool_result_error', 'error_code': 'url_not_accessible', 'url': url}}


def transcript(*blocks):
    return {'cve': CVE, 'turns': [{'response': {'content': list(blocks)}}], 'verdicts': {'u1': {'affected': 'yes'}}}


class FetchedPagesTests(unittest.TestCase):
    def test_fetched_pages_keeps_first_text_fetch_per_url_and_lists_non_text_documents(self):
        # Arrange
        fetches = transcript(failed_fetch('https://a.test'), fetch_block('https://a.test', 'first  \t page'),
                             fetch_block('https://a.test', 'second page'),
                             fetch_block('https://b.test', 'JVBERi0=', source_type='base64',
                                         media_type='application/pdf'))

        # Act
        pages, omitted = kev_truth_audit_evidence.fetched_pages(fetches)

        # Assert
        self.assertEqual(pages, [{'url': 'https://a.test', 'retrieved_at': '2026-11-28T12:00:00+00:00',
                                  'text': 'first page'}])
        self.assertEqual(omitted, [{'url': 'https://b.test', 'media_type': 'application/pdf'}])


class ExcerptTests(unittest.TestCase):
    def test_allocate_keeps_short_pages_whole_and_splits_the_rest_between_long_pages(self):
        # Act
        allowances = kev_truth_audit_evidence.allocate([10, 100, 100], 110)

        # Assert
        self.assertEqual(allowances, [10, 50, 50])

    def test_excerpt_of_long_page_keeps_opening_and_window_around_term_within_allowance(self):
        # Arrange
        text = 'a' * 5000 + 'Widget' + 'b' * 5000

        # Act
        excerpt = kev_truth_audit_evidence.excerpt(text, ['widget'], 4000)

        # Assert
        opening, window = excerpt.split(kev_truth_audit_evidence.GAP_MARKER)
        self.assertEqual(opening, 'a' * 1500)
        self.assertEqual(window, 'a' * 1000 + 'Widget' + 'b' * 1000)


class WritePacketsTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.sheet = root / 'sheet.csv'
        with self.sheet.open('w', encoding='utf-8', newline='') as handle:
            writer = csv.writer(handle)
            writer.writerow(FIELDS)
            writer.writerow(fixture_row('u1', CVE))
        self.transcripts = root / 'transcripts'
        self.transcripts.mkdir()
        self.destination = root / 'packets'

    def write_transcript(self, text):
        (self.transcripts / f'{CVE}.json').write_text(json.dumps(transcript(fetch_block('https://a.test', text))))

    def test_write_packets_omits_verdicts_and_records_packet_digest(self):
        # Arrange
        self.write_transcript('Advisory for product u1')

        # Act
        digests = kev_truth_audit_evidence.write_packets(self.transcripts, self.sheet, self.destination)

        # Assert
        packet = json.loads((self.destination / f'{CVE}.json').read_text(encoding='utf-8'))
        self.assertEqual(list(digests), [CVE])
        self.assertEqual(packet['documents'][0]['text'], 'Advisory for product u1')
        self.assertNotIn('verdicts', packet)

    def test_write_packets_refuses_to_change_an_existing_packet(self):
        # Arrange
        self.write_transcript('Advisory for product u1')
        kev_truth_audit_evidence.write_packets(self.transcripts, self.sheet, self.destination)
        self.write_transcript('Revised advisory')

        # Act / Assert
        with self.assertRaisesRegex(ValueError, 'immutable'):
            kev_truth_audit_evidence.write_packets(self.transcripts, self.sheet, self.destination)


if __name__ == '__main__':
    unittest.main()
