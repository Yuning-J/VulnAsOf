from contextlib import redirect_stderr
from datetime import date, datetime, timezone
import io
from pathlib import Path
import tempfile
import unittest

from experiments.fetch_inputs import fetch_inputs
from vulnasof.fetch.client import FetchClient
from vulnasof.fetch.models import HttpReply
from vulnasof.fetch.nvd_feeds import fetch_nvd_feeds
from vulnasof.fetch.provenance import ProvenanceStore
from vulnasof.sources.nvd_feeds import build_snapshot
from support.feed_builders import feed_bytes
from support.fetch_clock import FakeClock
from support.fetch_transport import FakeTransport


class FeedFetchTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.clock = FakeClock(datetime(2024, 1, 5, 12, tzinfo=timezone.utc))

    def test_current_snapshot_guard_runs_before_archive_creation_or_requests(self):
        transport = FakeTransport([])
        arguments = ['--output', str(self.root / 'archive'), '--start', '2024-01-01', '--end', '2024-01-04',
                     '--latest-allowed-day', '2024-01-04', '--sources', 'nvd-feeds']

        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            fetch_inputs(arguments, transport, self.clock, self.clock.sleep)

        self.assertEqual(transport.requests, [])
        self.assertFalse((self.root / 'archive').exists())

    def test_year_and_modified_feeds_resume_and_are_consumable_by_the_builder(self):
        transport = FakeTransport([HttpReply(200, feed_bytes([])), HttpReply(200, feed_bytes([]))])
        client = FetchClient(transport, self.clock, self.clock.sleep)
        store = ProvenanceStore(self.root)

        summary = fetch_nvd_feeds(store, client, date(2024, 1, 5), 2024)
        resumed_transport = FakeTransport([])
        resumed = fetch_nvd_feeds(ProvenanceStore(self.root), FetchClient(resumed_transport, self.clock, self.clock.sleep), date(2024, 1, 5), 2024)
        metadata = build_snapshot(self.root / summary['directory'], self.root / 'snapshot.jsonl', self.root / 'snapshot.sqlite')

        self.assertEqual(summary['downloaded'], 2)
        self.assertEqual(resumed['resumed'], 2)
        self.assertEqual(resumed_transport.requests, [])
        self.assertEqual(metadata['last_complete_day'], date(2024, 1, 4).toordinal())
        self.assertEqual(self.clock.sleeps, [0.6, 0.6])
        self.assertEqual(transport.requests[0]['url'], 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2024.json.gz')
        self.assertEqual(transport.requests[1]['url'], 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz')
