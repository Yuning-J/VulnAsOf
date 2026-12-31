from datetime import date
import gzip
import json
from pathlib import Path
import tempfile
import unittest

import numpy as np

from vulnasof.engine.replay import simulate
from vulnasof.engine.run import make_run
from vulnasof.labels.store import read_labels
from vulnasof.signals.reader import SignalReader
from vulnasof.sources.epss import read_epss
from vulnasof.sources.history import parse_details
from vulnasof.sources.snapshot import read_snapshot
from support.builders import raw_release, sample_vector, write_epss


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.first_day = date(2024, 1, 1).toordinal()

    def test_publication_score_change_and_kev_listing_are_visible_on_their_day(self):
        release, digest = raw_release(self.root, self.first_day)
        reader = SignalReader(release, digest)

        before = reader.view(self.first_day + 1)
        after = reader.view(self.first_day + 2)

        np.testing.assert_array_equal(before.columns, [0, 1, 2])
        self.assertEqual(before.cvss[0, 1], -1)
        self.assertFalse(before.kev[0])
        self.assertEqual(after.cvss[0, 1], 98)
        self.assertTrue(after.kev[0])

    def test_missing_epss_day_reuses_latest_file_without_a_lev_observation(self):
        release, digest = raw_release(self.root, self.first_day)
        reader = SignalReader(release, digest)

        missing = reader.view(self.first_day + 1)

        self.assertAlmostEqual(float(missing.epss[0]), 0.9, places=6)
        self.assertAlmostEqual(float(missing.lev[0]), 0.9 * 2 / 30)

    def test_view_keeps_no_future_kev_trace_and_no_label_fields(self):
        release, digest = raw_release(self.root, self.first_day)
        reader = SignalReader(release, digest)

        view = reader.view(self.first_day)

        np.testing.assert_array_equal(view.kev, [False, True])
        self.assertFalse(hasattr(view, 'labels'))
        self.assertFalse(hasattr(view, 'snapshot'))

    def test_old_view_is_unchanged_after_reader_advances_and_can_be_revisited(self):
        release, digest = raw_release(self.root, self.first_day)
        reader = SignalReader(release, digest)
        before = reader.view(self.first_day)

        reader.view(self.first_day + 3)
        revisited = reader.view(self.first_day)

        np.testing.assert_array_equal(before.cvss, revisited.cvss)
        self.assertEqual(before.cvss[0, 1], -1)

    def test_modified_release_file_is_rejected(self):
        release, digest = raw_release(self.root, self.first_day)
        with (release / 'kev.npy').open('ab') as listing_file:
            listing_file.write(b'tampered')

        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            SignalReader(release, digest)

    def test_wrong_pinned_manifest_is_rejected(self):
        release, _ = raw_release(self.root, self.first_day)

        with self.assertRaisesRegex(ValueError, 'pinned digest'):
            SignalReader(release, '0' * 64)

    def test_earliest_evidence_labels_use_reports_and_exclude_cisa(self):
        release, _ = raw_release(self.root, self.first_day)

        labels = read_labels(release)

        self.assertEqual(labels['earliest_evidence'][0], self.first_day + 1)
        self.assertEqual(labels['kev'][0], self.first_day + 2)

    def test_fixed_capacity_replay_has_hand_calculated_remediation_days(self):
        release, digest = raw_release(self.root, self.first_day)
        reader = SignalReader(release, digest)
        run = make_run(4, 'EPSS', 1.0, 'fixed', 'primary', -1)

        simulate(reader, [run], read_labels(release), 3, 9.0)

        np.testing.assert_array_equal(run.remediation_days, [self.first_day, self.first_day + 2, self.first_day + 1, self.first_day + 3])

    def test_cvss_vector_facts_have_the_same_day_visibility_as_scores(self):
        release, digest = raw_release(self.root, self.first_day)
        reader = SignalReader(release, digest)

        before = reader.vector_facts(self.first_day + 1)
        after = reader.vector_facts(self.first_day + 2)

        self.assertEqual(before[0][1], [])
        self.assertEqual(after[0][1][0][2], sample_vector())

    def test_each_epss_format_preserves_scores_and_model_version(self):
        cases = [('cve,epss', 'not-stated'), ('cve,epss,percentile', 'not-stated'),
                 ('#model_version:v2024,score_date:2024-01-01\ncve,epss,percentile', 'v2024')]

        for position, (header, expected_model) in enumerate(cases):
            path = self.root / f'epss-{position}.csv.gz'
            write_epss(path, header, [('CVE-2024-0001', 0.25)])

            identifiers, scores, model = read_epss(path, self.first_day)

            self.assertEqual(list(identifiers), ['CVE-2024-0001'])
            np.testing.assert_array_equal(scores, [0.25])
            self.assertEqual(model, expected_model)

    def test_invalid_epss_score_is_rejected(self):
        path = self.root / 'invalid.csv.gz'
        write_epss(path, 'cve,epss', [('CVE-2024-0001', 1.1)])

        with self.assertRaisesRegex(ValueError, 'Invalid EPSS scores'):
            read_epss(path, self.first_day)

    def test_unknown_epss_header_is_rejected(self):
        path = self.root / 'invalid.csv.gz'
        with gzip.open(path, 'wt') as score_file:
            score_file.write('identifier,score\n')

        with self.assertRaisesRegex(ValueError, 'Unexpected EPSS header'):
            read_epss(path, self.first_day)

    def test_malformed_history_vector_is_audited_and_invalidates_earlier_scores(self):
        failures = []
        change = {'cveId': 'CVE-2024-0001', 'created': '2024-01-01', 'cveChangeId': 'a', 'sourceIdentifier': 'vendor',
                  'details': [{'type': 'CVSS V3.1', 'action': 'Added', 'newValue': 'AV:*/AC:*/PR:*/UI:R/S:*/C:*/I:*/A:*'}]}

        details = parse_details(change, failures)

        self.assertTrue(details[0]['bad'])
        self.assertEqual(len(failures), 1)

    def test_snapshot_vector_score_disagreement_is_rejected(self):
        path = self.root / 'snapshot.jsonl'
        path.write_text(json.dumps({'cve_id': 'CVE-2024-0001', 'published': '2024-01-01', 'ssvc': [],
                                   'cvss': [{'version': '3.1', 'vector_string': sample_vector(), 'base_score': 1.0, 'scorer': 'vendor'}]}) + '\n')

        with self.assertRaisesRegex(ValueError, 'vector/score disagreement'):
            list(read_snapshot(path, self.first_day))

    def test_ssvc_assessment_is_absent_before_and_visible_on_its_day(self):
        release, digest = raw_release(self.root, self.first_day)
        reader = SignalReader(release, digest)

        before = reader.ssvc_facts(self.first_day + 1)
        after = reader.ssvc_facts(self.first_day + 2)
        view = reader.view(self.first_day + 2)

        self.assertEqual(before, {})
        self.assertEqual(after[0][0], self.first_day + 2)
        self.assertEqual(after[0][1]['exploitation'], 'active')
        self.assertEqual(view.exploitation[0], 'active')

    def test_fact_lookup_outside_release_window_is_rejected(self):
        release, digest = raw_release(self.root, self.first_day)
        reader = SignalReader(release, digest)

        with self.assertRaisesRegex(ValueError, 'outside release window'):
            reader.vector_facts(self.first_day + 4)

    def test_capacity_on_an_empty_opening_day_is_counted_and_not_carried(self):
        release, digest = raw_release(self.root, self.first_day, all_publish_next_day=True)
        reader = SignalReader(release, digest)
        run = make_run(4, 'EPSS', 1.0, 'fixed', 'primary', -1)

        simulate(reader, [run], read_labels(release), 3, 9.0)

        self.assertEqual(run.offered_capacity, 4)
        self.assertEqual(int(np.count_nonzero(run.remediation_days)), 3)
        np.testing.assert_array_equal(run.remediation_days, [self.first_day + 1, self.first_day + 3, self.first_day + 2, 0])
