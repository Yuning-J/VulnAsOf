from datetime import date
import json
from pathlib import Path
import tempfile
import unittest

import numpy as np

from vulnasof.engine.replay import simulate
from vulnasof.engine.run import make_run
from vulnasof.labels.store import read_labels
from vulnasof.signals.feed_build import build_feed_release
from vulnasof.signals.reader import SignalReader
from vulnasof.sources.nvd_feeds import build_snapshot
from support.feed_builders import feed_cve, rejected_inputs, write_feeds


class FeedReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.first_day = date(2024, 1, 1).toordinal()

    def build(self, last_day=738889, include_rejected=True):
        return build_feed_release(self.root / 'feed-release', self.root / 'feeds', self.root / 'history', self.root / 'epss',
                                  self.root / 'kev.csv', self.root / 'reports.db', self.root / 'patches.csv', self.root / 'provenance.tsv',
                                  self.first_day, last_day, self.first_day, last_day, [self.first_day + 1], include_rejected)

    def test_modified_feed_wins_equal_timestamp_and_records_feed_generation(self):
        first = feed_cve(text='year version')
        changed = feed_cve(text='modified version')
        write_feeds(self.root / 'feeds', [first], [changed])

        metadata = build_snapshot(self.root / 'feeds', self.root / 'snapshot.jsonl', self.root / 'snapshot.sqlite')

        record = json.loads((self.root / 'snapshot.jsonl').read_text())
        self.assertEqual(record['descriptions'][0]['value'], 'modified version')
        self.assertEqual(metadata['last_complete_day'], self.first_day + 3)
        self.assertEqual(len(metadata['feeds']), 2)

    def test_tampered_feed_is_rejected_before_normalization(self):
        write_feeds(self.root / 'feeds', [feed_cve()])
        with (self.root / 'feeds/nvdcve-2.0-2024.json.gz').open('ab') as feed_file:
            feed_file.write(b'changed')

        with self.assertRaisesRegex(ValueError, 'differs from provenance'):
            build_snapshot(self.root / 'feeds', self.root / 'snapshot.jsonl', self.root / 'snapshot.sqlite')

    def test_subsecond_update_is_newer_than_a_whole_second_timestamp(self):
        year = feed_cve(text='whole second')
        modified = feed_cve(text='later fraction')
        modified['lastModified'] = '2024-01-04T00:00:00.100'
        write_feeds(self.root / 'feeds', [year], [modified])

        build_snapshot(self.root / 'feeds', self.root / 'snapshot.jsonl', self.root / 'snapshot.sqlite')

        record = json.loads((self.root / 'snapshot.jsonl').read_text())
        self.assertEqual(record['descriptions'][0]['value'], 'later fraction')

    def test_window_beyond_last_complete_feed_day_is_rejected(self):
        rejected_inputs(self.root)

        with self.assertRaisesRegex(ValueError, 'last complete UTC snapshot day'):
            self.build(last_day=self.first_day + 4)

        self.assertFalse((self.root / 'feed-release').exists())

    def test_only_public_rejected_cves_are_restored_and_receive_a_dated_exit(self):
        rejected_inputs(self.root)

        digest = self.build()
        reader = SignalReader(self.root / 'feed-release', digest)

        self.assertEqual(reader.manifest['schema_version'], 3)
        self.assertIn('CVE-2024-0005', reader.view(self.first_day).identifiers)
        self.assertNotIn('CVE-2024-0005', reader.view(self.first_day + 2).identifiers)
        self.assertNotIn('CVE-2024-0006', reader.catalog['identifiers'])
        self.assertNotIn('CVE-2024-0007', reader.catalog['identifiers'])
        self.assertEqual(reader.description_facts(self.first_day)[4][1], 'public five')

    def test_rejected_cve_that_would_rank_first_on_its_exit_day_is_never_remediated(self):
        rejected_inputs(self.root)
        digest = self.build()
        reader = SignalReader(self.root / 'feed-release', digest)
        run = make_run(5, 'EPSS', 0.8, 'fixed', 'primary', -1)

        simulate(reader, [run], read_labels(reader.directory), 3, 9.0)

        self.assertEqual(run.remediation_days[4], 0)
        self.assertEqual(np.count_nonzero(run.remediation_days), 4)

    def test_rejected_cves_cannot_be_labels_even_when_a_raw_label_mentions_them(self):
        rejected_inputs(self.root)
        self.build()

        labels = read_labels(self.root / 'feed-release')

        for field in ('kev', 'kev_same_cohort', 'earliest_evidence', 'evidence_all', 'non_kev_reports'):
            self.assertEqual(labels[field][4], 0)

    def test_historical_kev_membership_remains_visible_while_evaluation_label_is_excluded(self):
        rejected_inputs(self.root)
        kev_path = self.root / 'kev.csv'
        kev_path.write_text(kev_path.read_text().replace('CVE-2024-0005,2024-01-03', 'CVE-2024-0005,2024-01-02'))
        digest = self.build()
        reader = SignalReader(self.root / 'feed-release', digest)

        view = reader.view(self.first_day + 1)
        position = int(np.flatnonzero(view.columns == 4)[0])

        self.assertTrue(view.kev[position])
        self.assertEqual(read_labels(reader.directory)['kev'][4], 0)
        self.assertNotIn(4, reader.view(self.first_day + 2).columns)

    def test_without_rejected_variant_preserves_the_active_universe(self):
        rejected_inputs(self.root)

        digest = self.build(include_rejected=False)
        reader = SignalReader(self.root / 'feed-release', digest)

        self.assertEqual(len(reader.catalog['identifiers']), 4)
        self.assertTrue(np.all(reader.rejections == 0))

    def test_unrejected_cve_reenters_after_a_closed_inactive_interval(self):
        rejected_inputs(self.root, cycles=True)

        digest = self.build()
        reader = SignalReader(self.root / 'feed-release', digest)

        self.assertIn('CVE-2024-0005', reader.view(self.first_day).identifiers)
        self.assertNotIn('CVE-2024-0005', reader.view(self.first_day + 1).identifiers)
        self.assertIn('CVE-2024-0005', reader.view(self.first_day + 2).identifiers)
        self.assertNotIn('CVE-2024-0005', reader.view(self.first_day + 3).identifiers)
