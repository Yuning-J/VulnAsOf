"""Real miniature release tests day lookup, visibility and model versions."""
from datetime import date
import tempfile
import gzip
import unittest
from pathlib import Path

import numpy as np

from tests.support.builders import raw_release
from vulnasof.reevaluation.score_lookup import ScoreLookup, version_switch
from vulnasof.reevaluation.vector_lookup import choose_vector
from vulnasof.sources.epss import read_epss

from vulnasof.signals.reader import SignalReader


class ScoreLookupTests(unittest.TestCase):
    def test_latest_on_or_before_query_matches_decision_view(self):
        with tempfile.TemporaryDirectory() as directory:
            release, digest = raw_release(directory)
            reader = SignalReader(release, digest)
            lookup = ScoreLookup(reader)

            for day in (738886, 738887, 738888, 738889):
                view = reader.view(day)
                days = np.full(len(view.columns), day)
                np.testing.assert_array_equal(lookup.cvss(view.columns, days), view.cvss / 10)
                np.testing.assert_array_equal(lookup.epss(view.columns, days), view.epss)

    def test_future_publication_is_hidden_and_outside_window_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            release, digest = raw_release(directory)
            lookup = ScoreLookup(SignalReader(release, digest))

            self.assertEqual(lookup.epss(np.array([3]), np.array([738886]))[0], -1)
            with self.assertRaises(ValueError):
                lookup.cvss(np.array([0]), np.array([738885]))

    def test_model_boundary_uses_stated_version_not_score_date(self):
        metadata = [{'day': 1, 'model_version': 'v2022.01.01'}, {'day': 2, 'model_version': 'v2023.03.01'}]

        before, after = version_switch(metadata, 'v2023.03.01')

        self.assertEqual((before['day'], after['day']), (1, 2))

    def test_raw_model_metadata_distinguishes_switch_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'epss.csv.gz'
            # The existing fixture helper omits metadata, so write this raw boundary explicitly.
            with gzip.open(path, 'wt') as handle:
                handle.write('#model_version:v2023.03.01,score_date:2023-03-07T00:00:00Z\ncve,epss,percentile\nCVE-2023-1000,0.36,0.9\n')

            _, scores, version = read_epss(path, date(2023, 3, 7).toordinal())

            self.assertEqual(version, 'v2023.03.01')
            self.assertEqual(scores[0], .36)

    def test_chosen_cvss_prefers_nvd_v3_over_higher_non_nvd(self):
        vectors = [[1, '3.1', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'],
                   [0, '3.1', 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H']]

        chosen = choose_vector(vectors)

        self.assertEqual(chosen[:3], (8.8, 'NVD_PRIMARY', '3.1'))

    def test_same_day_last_point_and_unknown_tombstone_replace_prior_score(self):
        with tempfile.TemporaryDirectory() as directory:
            release, digest = raw_release(directory)
            reader = SignalReader(release, digest)
            reader.changes = {'columns': np.array([0, 0, 0, 0]),
                              'days': np.array([738886, 738888, 738888, 738889]),
                              'scores': np.array([[10, 20, 30, 30], [40, 50, 60, 60],
                                                  [70, 80, 90, 90], [-1, -1, -1, -1]])}
            lookup = ScoreLookup(reader)

            scores = lookup.cvss(np.array([0, 0, 0, 0]), np.array([738886, 738887, 738888, 738889]))

            np.testing.assert_array_equal(scores[:, 3], [3, 3, 9, -.1])

    def test_temporary_rejection_hides_score_until_resumption(self):
        with tempfile.TemporaryDirectory() as directory:
            release, digest = raw_release(directory)
            reader = SignalReader(release, digest)
            reader.rejection_pauses = [(0, 738887, 738889)]
            lookup = ScoreLookup(reader)

            scores = lookup.epss(np.array([0, 0, 0]), np.array([738886, 738887, 738889]))

            np.testing.assert_allclose(scores, [.9, -1, .9])

    def test_lookup_uses_release_score_when_a_daily_file_omits_a_cve(self):
        with tempfile.TemporaryDirectory() as directory:
            release, digest = raw_release(directory, omit_epss_on_day_three=True)
            lookup = ScoreLookup(SignalReader(release, digest))

            scores = lookup.epss(np.array([0, 0, 0]), np.array([738886, 738888, 738889]))

            np.testing.assert_allclose(scores, [.9, -1, .9])
