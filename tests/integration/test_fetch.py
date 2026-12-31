from contextlib import redirect_stderr
from datetime import date, datetime, timedelta, timezone
from functools import partial
import csv
import gzip
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from urllib.parse import parse_qs, urlparse

from experiments.fetch_inputs import fetch_inputs
from vulnasof.fetch.client import FetchClient
from vulnasof.fetch.epss import fetch_epss
from vulnasof.fetch.history import fetch_history, history_windows
from vulnasof.fetch.kev import fetch_kev
from vulnasof.fetch.models import HttpReply
from vulnasof.fetch.provenance import ProvenanceStore
from vulnasof.signals.build import build_release
from vulnasof.signals.reader import SignalReader
from vulnasof.sources.provenance import verify_provenance
from vulnasof.sources.kev import read_kev
from support.builders import raw_release
from support.cli import run_cli
from support.fetch_builders import epss_content, fetch_arguments, history_content, kev_content
from support.fetch_clock import FakeClock
from support.fetch_transport import FakeTransport


class FetchTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.clock = FakeClock()
        self.first_day = date(2024, 1, 1)

    def client(self, replies):
        transport = FakeTransport(replies)
        return FetchClient(transport, self.clock, self.clock.sleep), transport

    def provenance(self, directory=None):
        archive_directory = directory if directory is not None else self.root
        with (archive_directory / 'provenance.tsv').open(newline='') as provenance_file:
            return list(csv.DictReader(provenance_file, delimiter='\t'))

    def test_epss_range_records_the_missing_day_and_preserves_gzip_bytes(self):
        first_content = epss_content(score=0.3)
        third_content = epss_content(score=0.4)
        client, transport = self.client([HttpReply(200, first_content), HttpReply(404, b'absent'), HttpReply(200, third_content)])
        store = ProvenanceStore(self.root)

        summary = fetch_epss(store, client, self.first_day, self.first_day + timedelta(days=2))

        self.assertEqual(summary, {'downloaded': 2, 'resumed': 0, 'missing_days': ['2024-01-02']})
        self.assertEqual((self.root / 'epss_daily/epss_scores-2024-01-01.csv.gz').read_bytes(), first_content)
        self.assertFalse((self.root / 'epss_daily/epss_scores-2024-01-02.csv.gz').exists())
        self.assertEqual(self.clock.sleeps, [0.4, 0.4, 0.4])
        self.assertEqual(len(transport.requests), 3)
        rows = self.provenance()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]['sha256'], hashlib.sha256(first_content).hexdigest())
        self.assertEqual(int(rows[0]['bytes']), len(first_content))

    def test_epss_403_is_reported_as_unavailable_without_retries(self):
        client, transport = self.client([HttpReply(403, b'absent')])

        summary = fetch_epss(ProvenanceStore(self.root), client, self.first_day, self.first_day)

        self.assertEqual(summary['missing_days'], ['2024-01-01'])
        self.assertEqual(len(transport.requests), 1)
        self.assertEqual(self.provenance(), [])

    def test_epss_completed_files_are_resumed_without_requests_or_pacing(self):
        client, _ = self.client([HttpReply(200, epss_content())])
        fetch_epss(ProvenanceStore(self.root), client, self.first_day, self.first_day)
        prior_provenance = (self.root / 'provenance.tsv').read_bytes()
        resumed_client, transport = self.client([])
        prior_sleep_count = len(self.clock.sleeps)

        summary = fetch_epss(ProvenanceStore(self.root), resumed_client, self.first_day, self.first_day)

        self.assertEqual(summary['resumed'], 1)
        self.assertEqual(transport.requests, [])
        self.assertEqual(len(self.clock.sleeps), prior_sleep_count)
        self.assertEqual((self.root / 'provenance.tsv').read_bytes(), prior_provenance)

    def test_an_unprovenanced_file_is_requested_again_and_gets_one_row(self):
        target = self.root / 'epss_daily/epss_scores-2024-01-01.csv.gz'
        target.parent.mkdir()
        target.write_bytes(b'incomplete archive')
        body = epss_content()
        client, transport = self.client([HttpReply(200, body)])

        fetch_epss(ProvenanceStore(self.root), client, self.first_day, self.first_day)

        self.assertEqual(len(transport.requests), 1)
        self.assertEqual(target.read_bytes(), body)
        self.assertEqual(len(self.provenance()), 1)

    def test_missing_cached_file_is_repaired_without_duplicate_provenance(self):
        client, _ = self.client([HttpReply(200, epss_content())])
        fetch_epss(ProvenanceStore(self.root), client, self.first_day, self.first_day)
        target = self.root / 'epss_daily/epss_scores-2024-01-01.csv.gz'
        target.unlink()
        replacement = epss_content(score=0.5)
        retry_client, _ = self.client([HttpReply(200, replacement)])

        summary = fetch_epss(ProvenanceStore(self.root), retry_client, self.first_day, self.first_day)

        self.assertEqual(summary['downloaded'], 1)
        self.assertEqual(len(self.provenance()), 1)
        self.assertEqual(self.provenance()[0]['sha256'], hashlib.sha256(replacement).hexdigest())

    def test_a_staged_archive_completes_its_provenance_commit_without_a_request(self):
        client, _ = self.client([HttpReply(200, epss_content())])
        fetch_epss(ProvenanceStore(self.root), client, self.first_day, self.first_day)
        target = self.root / 'epss_daily/epss_scores-2024-01-01.csv.gz'
        target.rename(target.with_name(target.name + '.part'))
        resumed_client, transport = self.client([])

        summary = fetch_epss(ProvenanceStore(self.root), resumed_client, self.first_day, self.first_day)

        self.assertEqual(summary['resumed'], 1)
        self.assertTrue(target.exists())
        self.assertEqual(transport.requests, [])

    def test_cache_digest_mismatch_is_rejected_before_any_request(self):
        client, _ = self.client([HttpReply(200, epss_content())])
        fetch_epss(ProvenanceStore(self.root), client, self.first_day, self.first_day)
        target = self.root / 'epss_daily/epss_scores-2024-01-01.csv.gz'
        target.write_bytes(epss_content(score=0.7))
        resumed_client, transport = self.client([])

        with self.assertRaisesRegex(ValueError, 'differs from provenance'):
            fetch_epss(ProvenanceStore(self.root), resumed_client, self.first_day, self.first_day)

        self.assertEqual(transport.requests, [])

    def test_epss_unexpected_formats_are_not_archived(self):
        client, _ = self.client([HttpReply(200, gzip.compress(b'html,error\n'))])

        with self.assertRaisesRegex(ValueError, 'Unexpected EPSS header'):
            fetch_epss(ProvenanceStore(self.root), client, self.first_day, self.first_day)

        self.assertEqual(self.provenance(), [])
        self.assertFalse((self.root / 'epss_daily').exists())

    def test_epss_all_three_headers_are_accepted_and_metadata_date_is_checked(self):
        headers = ('cve,epss', 'cve,epss,percentile', '#model_version:v2024,score_date:2024-01-03\ncve,epss,percentile')
        replies = []
        for header in headers:
            replies.append(HttpReply(200, epss_content(header)))
        client, _ = self.client(replies)

        summary = fetch_epss(ProvenanceStore(self.root), client, self.first_day, self.first_day + timedelta(days=2))

        self.assertEqual(summary['downloaded'], 3)
        self.assertEqual(len(self.provenance()), 3)

    def test_history_windows_split_after_120_days_without_a_gap(self):
        last_day = self.first_day + timedelta(days=120)

        windows = list(history_windows(self.first_day, last_day))

        self.assertEqual(windows, [(date(2024, 1, 1), date(2024, 4, 29)), (date(2024, 4, 30), date(2024, 4, 30))])

    def test_history_pages_advance_by_events_saved_until_the_total_is_reached(self):
        first_content = history_content(0, 2, 3)
        second_content = history_content(2, 1, 3)
        client, transport = self.client([HttpReply(200, first_content), HttpReply(200, second_content)])

        summary = fetch_history(ProvenanceStore(self.root), client, self.first_day, self.first_day)

        self.assertEqual(summary['events'], 3)
        self.assertEqual(summary['windows'][0], {'first_day': '2024-01-01', 'last_day': '2024-01-01', 'declared_events': 3, 'saved_events': 3, 'pages': 2})
        self.assertEqual(self.clock.sleeps, [6.5, 6.5])
        query = parse_qs(urlparse(transport.requests[1]['url']).query)
        self.assertEqual(query['startIndex'], ['2'])
        self.assertEqual(query['resultsPerPage'], ['5000'])
        self.assertEqual(query['changeEndDate'], ['2024-01-01T23:59:59.999Z'])
        target = self.root / 'nvd_history/2024-01-01_0000000.json.gz'
        self.assertEqual(gzip.decompress(target.read_bytes()), first_content)
        row = self.provenance()[0]
        self.assertEqual(row['sha256'], hashlib.sha256(first_content).hexdigest())
        self.assertEqual(int(row['bytes']), len(first_content))
        self.assertNotEqual(row['sha256'], hashlib.sha256(target.read_bytes()).hexdigest())
        self.assertTrue((self.root / 'nvd_history/2024-01-01_0000002.json.gz').exists())

    def test_history_short_window_fails_and_does_not_archive_the_empty_tail(self):
        client, _ = self.client([HttpReply(200, history_content(0, 2, 3)), HttpReply(200, history_content(2, 0, 3))])

        with self.assertRaisesRegex(ValueError, 'ends short.*startIndex=2'):
            fetch_history(ProvenanceStore(self.root), client, self.first_day, self.first_day)

        self.assertEqual(len(self.provenance()), 1)
        self.assertFalse((self.root / 'nvd_history/2024-01-01_0000002.json.gz').exists())

    def test_history_total_changing_between_pages_is_rejected(self):
        client, _ = self.client([HttpReply(200, history_content(0, 1, 2)), HttpReply(200, history_content(1, 1, 3))])

        with self.assertRaisesRegex(ValueError, 'total changed'):
            fetch_history(ProvenanceStore(self.root), client, self.first_day, self.first_day)

        self.assertEqual(len(self.provenance()), 1)

    def test_history_empty_window_is_complete_and_resume_needs_no_request(self):
        client, _ = self.client([HttpReply(200, history_content(0, 0, 0))])
        fetch_history(ProvenanceStore(self.root), client, self.first_day, self.first_day)
        resumed_client, transport = self.client([])

        summary = fetch_history(ProvenanceStore(self.root), resumed_client, self.first_day, self.first_day)

        self.assertEqual(summary['events'], 0)
        self.assertEqual(summary['resumed_pages'], 1)
        self.assertEqual(transport.requests, [])

    def test_history_resumes_completed_pages_after_bounded_failure(self):
        replies = [HttpReply(200, history_content(0, 2, 3))]
        for attempt in range(6):
            replies.append(HttpReply(503, b'busy'))
        client, transport = self.client(replies)
        store = ProvenanceStore(self.root)
        with self.assertRaisesRegex(RuntimeError, 'after 6 attempts: .*startIndex=2'):
            fetch_history(store, client, self.first_day, self.first_day)
        resumed_client, resumed_transport = self.client([HttpReply(200, history_content(2, 1, 3))])

        summary = fetch_history(ProvenanceStore(self.root), resumed_client, self.first_day, self.first_day)

        self.assertEqual(len(transport.requests), 7)
        self.assertEqual(summary['events'], 3)
        self.assertEqual(summary['resumed_pages'], 1)
        self.assertEqual(len(resumed_transport.requests), 1)
        self.assertIn('startIndex=2', resumed_transport.requests[0]['url'])
        self.assertEqual(len(self.provenance()), 2)

    def test_different_history_queries_cannot_silently_reuse_the_same_filename(self):
        client, _ = self.client([HttpReply(200, history_content(0, 1, 1))])
        fetch_history(ProvenanceStore(self.root), client, self.first_day, self.first_day)
        resumed_client, transport = self.client([])

        with self.assertRaisesRegex(ValueError, 'provenance URL differs'):
            fetch_history(ProvenanceStore(self.root), resumed_client, self.first_day, self.first_day + timedelta(days=1))

        self.assertEqual(transport.requests, [])

    def test_kev_is_saved_with_utc_retrieval_date_and_exact_csv_provenance(self):
        self.clock = FakeClock(datetime(2024, 1, 2, 1, tzinfo=timezone(timedelta(hours=2))))
        content = kev_content()
        client, transport = self.client([HttpReply(200, content)])

        summary = fetch_kev(ProvenanceStore(self.root), client, self.first_day + timedelta(days=2))

        self.assertEqual(summary['file'], 'labels/known_exploited_vulnerabilities-2024-01-01.csv')
        self.assertEqual(summary['records'], 1)
        self.assertEqual((self.root / summary['file']).read_bytes(), content)
        row = self.provenance()[0]
        self.assertEqual(row['sha256'], hashlib.sha256(content).hexdigest())
        self.assertEqual(int(row['bytes']), len(content))
        self.assertEqual(row['retrieved_at'], '2024-01-01T23:00:00+00:00')
        self.assertEqual(self.clock.sleeps, [0.6])
        self.assertEqual(transport.requests[0]['url'], 'https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv')

    def test_kev_same_day_is_resumed_and_a_new_day_gets_a_new_snapshot(self):
        client, _ = self.client([HttpReply(200, kev_content())])
        fetch_kev(ProvenanceStore(self.root), client, self.first_day + timedelta(days=2))
        resumed_client, no_requests = self.client([])
        resumed = fetch_kev(ProvenanceStore(self.root), resumed_client, self.first_day + timedelta(days=2))
        self.clock.current_time += timedelta(days=1)
        next_client, next_transport = self.client([HttpReply(200, kev_content())])

        next_snapshot = fetch_kev(ProvenanceStore(self.root), next_client, self.first_day + timedelta(days=2))

        self.assertEqual(resumed['resumed'], 1)
        self.assertEqual(no_requests.requests, [])
        self.assertEqual(next_snapshot['file'], 'labels/known_exploited_vulnerabilities-2024-01-02.csv')
        self.assertEqual(len(next_transport.requests), 1)
        self.assertEqual(len(self.provenance()), 2)

    def test_cli_rejects_a_reserved_period_before_request_clock_or_directory_creation(self):
        target = self.root / 'blocked'
        arguments = fetch_arguments(target, '2024-01-01', '2024-01-03', '2024-01-02', ['epss'])
        transport = FakeTransport([])

        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as failure:
            fetch_inputs(arguments, transport, self.clock, self.clock.sleep)

        self.assertEqual(failure.exception.code, 2)
        self.assertEqual(transport.requests, [])
        self.assertEqual(self.clock.read_count, 0)
        self.assertFalse(target.exists())

    def test_cli_requires_latest_allowed_day(self):
        arguments = fetch_arguments(self.root / 'blocked', '2024-01-01', '2024-01-01', None, ['epss'])
        transport = FakeTransport([])

        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            fetch_inputs(arguments, transport, self.clock, self.clock.sleep)

        self.assertEqual(transport.requests, [])
        self.assertFalse((self.root / 'blocked').exists())

    def test_cli_rejects_reversed_dates(self):
        arguments = fetch_arguments(self.root / 'blocked', '2024-01-02', '2024-01-01', '2024-01-03', ['epss'])

        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            fetch_inputs(arguments, FakeTransport([]), self.clock, self.clock.sleep)

        self.assertFalse((self.root / 'blocked').exists())

    def test_cli_fetches_all_sources_records_each_request_and_summarizes_the_range(self):
        transport = FakeTransport([HttpReply(200, epss_content()), HttpReply(200, history_content(0, 1, 1)), HttpReply(200, kev_content())])
        arguments = fetch_arguments(self.root, '2024-01-01', '2024-01-01', '2024-01-01', ['epss', 'nvd-history', 'kev'])

        summary = fetch_inputs(arguments, transport, self.clock, self.clock.sleep)

        self.assertEqual(summary['sources']['epss']['downloaded'], 1)
        self.assertEqual(summary['sources']['nvd-history']['events'], 1)
        self.assertEqual(summary['sources']['kev']['records'], 1)
        self.assertEqual(json.loads((self.root / 'fetch_summary.json').read_text()), summary)
        self.assertEqual(len(self.provenance()), 3)
        for request in transport.requests:
            self.assertEqual(request['headers'], {'User-Agent': 'python-research-client/0.1'})
        self.assertEqual(self.clock.sleeps, [0.4, 6.5, 0.6])

    def test_fetched_layout_builds_a_release_without_changing_existing_parsers(self):
        local = self.root / 'local'
        local.mkdir()
        raw_release(local)
        downloaded = self.root / 'downloaded'
        transport = FakeTransport([HttpReply(200, epss_content()), HttpReply(200, history_content(0, 1, 1)), HttpReply(200, kev_content())])
        arguments = fetch_arguments(downloaded, '2024-01-01', '2024-01-01', '2024-01-01', ['epss', 'nvd-history', 'kev'])
        summary = fetch_inputs(arguments, transport, self.clock, self.clock.sleep)
        release = self.root / 'fetched-release'
        first_day = self.first_day.toordinal()

        digest = build_release(release, local / 'snapshot.jsonl', downloaded / 'nvd_history', downloaded / 'epss_daily',
                               downloaded / summary['sources']['kev']['file'], local / 'reports.db', local / 'patches.csv',
                               downloaded / 'provenance.tsv', first_day, first_day, first_day, first_day, [])
        reader = SignalReader(release, digest)

        self.assertAlmostEqual(float(reader.epss[0, 0]), 0.3, places=6)
        self.assertEqual(reader.listings[0], first_day)
        self.assertEqual(len(verify_provenance(downloaded / 'provenance.tsv', [downloaded / 'epss_daily', downloaded / 'nvd_history'])), 2)

    def test_command_line_help_documents_the_required_guard_and_sources(self):
        execution = run_cli('experiments.fetch_inputs', ['--help'])

        self.assertEqual(execution.returncode, 0)
        self.assertIn('--latest-allowed-day', execution.stdout)
        self.assertIn('nvd-history', execution.stdout)

    def test_history_split_windows_are_requested_with_bounded_nonoverlapping_dates(self):
        client, transport = self.client([HttpReply(200, history_content(0, 0, 0)), HttpReply(200, history_content(0, 0, 0))])
        last_day = self.first_day + timedelta(days=120)

        summary = fetch_history(ProvenanceStore(self.root), client, self.first_day, last_day)

        first_query = parse_qs(urlparse(transport.requests[0]['url']).query)
        second_query = parse_qs(urlparse(transport.requests[1]['url']).query)
        self.assertEqual(first_query['changeEndDate'], ['2024-04-29T23:59:59.999Z'])
        self.assertEqual(second_query['changeStartDate'], ['2024-04-30T00:00:00.000Z'])
        self.assertEqual(second_query['changeEndDate'], ['2024-04-30T23:59:59.999Z'])
        self.assertEqual(len(summary['windows']), 2)
        self.assertEqual(len(self.provenance()), 2)

    def test_history_unexpected_offset_is_rejected_before_archiving(self):
        client, _ = self.client([HttpReply(200, history_content(1, 1, 2))])

        with self.assertRaisesRegex(ValueError, 'unexpected offset'):
            fetch_history(ProvenanceStore(self.root), client, self.first_day, self.first_day)

        self.assertEqual(self.provenance(), [])

    def test_history_duplicate_events_are_not_counted_toward_window_completion(self):
        first = history_content(0, 1, 2)
        second = json.loads(history_content(1, 1, 2))
        second['cveChanges'][0]['change']['cveChangeId'] = json.loads(first)['cveChanges'][0]['change']['cveChangeId']
        client, _ = self.client([HttpReply(200, first), HttpReply(200, json.dumps(second).encode())])

        with self.assertRaisesRegex(ValueError, 'missing or repeated'):
            fetch_history(ProvenanceStore(self.root), client, self.first_day, self.first_day)

        self.assertEqual(len(self.provenance()), 1)

    def test_wrong_epss_metadata_date_is_rejected_before_archiving(self):
        content = epss_content('#model_version:v2024,score_date:2024-01-02\ncve,epss,percentile')
        client, _ = self.client([HttpReply(200, content)])

        with self.assertRaisesRegex(ValueError, 'metadata differs'):
            fetch_epss(ProvenanceStore(self.root), client, self.first_day, self.first_day)

        self.assertEqual(self.provenance(), [])

    def test_kev_duplicate_cves_are_rejected_before_archiving(self):
        content = kev_content() + b'CVE-2024-0001,2024-01-02\n'
        client, _ = self.client([HttpReply(200, content)])

        with self.assertRaisesRegex(ValueError, 'Duplicate KEV'):
            fetch_kev(ProvenanceStore(self.root), client, self.first_day + timedelta(days=2))

        self.assertEqual(self.provenance(), [])

    def test_kev_utf8_byte_order_mark_is_preserved_and_readable_by_the_label_parser(self):
        content = b'\xef\xbb\xbf' + kev_content()
        client, _ = self.client([HttpReply(200, content)])

        summary = fetch_kev(ProvenanceStore(self.root), client, self.first_day + timedelta(days=2))

        from_parser = read_kev(self.root / summary['file'], self.first_day.toordinal())
        self.assertEqual(from_parser, {'CVE-2024-0001': self.first_day.toordinal()})
        self.assertEqual((self.root / summary['file']).read_bytes(), content)

    def test_cli_blocks_a_current_kev_snapshot_beyond_the_allowed_day(self):
        self.clock.current_time = datetime(2024, 1, 2, tzinfo=timezone.utc)
        target = self.root / 'blocked'
        arguments = fetch_arguments(target, '2024-01-01', '2024-01-01', '2024-01-01', ['epss', 'kev'])
        transport = FakeTransport([])

        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as failure:
            fetch_inputs(arguments, transport, self.clock, self.clock.sleep)

        self.assertEqual(failure.exception.code, 2)
        self.assertEqual(transport.requests, [])
        self.assertFalse(target.exists())

    def test_kev_guard_is_checked_immediately_before_a_request(self):
        client, transport = self.client([])
        store = ProvenanceStore(self.root)
        self.clock.current_time = datetime(2024, 1, 2, tzinfo=timezone.utc)

        with self.assertRaisesRegex(ValueError, 'exceeds the latest allowed day'):
            fetch_kev(store, client, self.first_day)

        self.assertEqual(transport.requests, [])
        self.assertEqual(self.provenance(), [])

    def test_matching_staged_history_recovers_even_when_the_old_target_is_not_gzip(self):
        content = history_content(0, 1, 1)
        client, _ = self.client([HttpReply(200, content)])
        fetch_history(ProvenanceStore(self.root), client, self.first_day, self.first_day)
        target = self.root / 'nvd_history/2024-01-01_0000000.json.gz'
        target.with_name(target.name + '.part').write_bytes(target.read_bytes())
        target.write_bytes(b'interrupted old file')
        resumed_client, transport = self.client([])

        summary = fetch_history(ProvenanceStore(self.root), resumed_client, self.first_day, self.first_day)

        self.assertEqual(summary['resumed_pages'], 1)
        self.assertEqual(gzip.decompress(target.read_bytes()), content)
        self.assertEqual(transport.requests, [])

    def test_kev_response_crossing_the_allowed_utc_day_is_not_archived(self):
        self.clock.current_time = datetime(2024, 1, 1, 23, 59, 59, tzinfo=timezone.utc)
        transport = FakeTransport([HttpReply(200, kev_content())], before_request=partial(self.clock.sleep, 2))
        client = FetchClient(transport, self.clock, self.clock.sleep)
        store = ProvenanceStore(self.root)

        with self.assertRaisesRegex(ValueError, 'crossed beyond the latest allowed day'):
            fetch_kev(store, client, self.first_day)

        self.assertEqual(len(transport.requests), 1)
        self.assertEqual(self.provenance(), [])
        self.assertFalse((self.root / 'labels').exists())

    def test_archive_paths_cannot_leave_or_alias_the_output_directory(self):
        store = ProvenanceStore(self.root)
        unsafe_paths = ('../outside', '.', 'provenance.tsv', './epss_daily/file.gz')

        for relative_path in unsafe_paths:
            with self.subTest(relative_path=relative_path), self.assertRaisesRegex(ValueError, 'Unsafe archive path'):
                store.read(relative_path, 'https://example.org/file')
