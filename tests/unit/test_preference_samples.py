"""Label and prospective sample boundary contracts."""
from datetime import date
import unittest

import numpy as np

from vulnasof.preferences.samples import label, sample_indices


class PreferenceSampleTests(unittest.TestCase):
    def test_inclusive_180_day_boundary_accepts_179_and_180_only(self):
        for offset, expected in ((179, 1), (180, 1), (181, 0)):
            with self.subTest(offset=offset):
                outcome, visible = label(1000, 1000 + offset, 0, 180, 2000)

                self.assertEqual(outcome, expected)
                self.assertEqual(visible, 1000 + min(offset, 180))

    def test_kev_only_and_evidence_only_each_create_positive_labels(self):
        for kev, evidence in ((1100, 0), (0, 1100)):
            with self.subTest(kev=kev):
                self.assertEqual(label(1000, kev, evidence, 180, 2000), (1, 1100))

    def test_prepublication_evidence_is_known_positive_at_publication(self):
        self.assertEqual(label(1000, 0, 990, 180, 2000), (1, 1000))

    def test_incomplete_followup_refuses_even_an_early_positive(self):
        with self.assertRaisesRegex(ValueError, 'Incomplete follow-up'):
            label(1000, 1001, 0, 180, 1179)

    def test_60_day_sensitivity_has_its_own_boundary(self):
        self.assertEqual(label(1000, 1060, 0, 60, 2000), (1, 1060))
        self.assertEqual(label(1000, 1061, 0, 60, 2000), (0, 1060))

    def test_prior_refuses_followup_after_january_1_and_accepts_exact_boundary(self):
        cutoff = date(2023, 1, 1).toordinal()
        publications = np.array([cutoff - 181, cutoff - 180, cutoff - 179])

        indices = sample_indices(publications, cutoff - 500, cutoff + 500, 2023, 180, prior=True)

        self.assertEqual(indices.tolist(), [0, 1])

    def test_prior_never_approximates_publication_features_before_release_start(self):
        cutoff = date(2022, 1, 1).toordinal()
        publications = np.array([cutoff - 300])

        indices = sample_indices(publications, cutoff - 250, cutoff + 500, 2022, 180, prior=True)

        self.assertEqual(indices.tolist(), [])

    def test_publication_cohort_has_no_future_rejection_filter(self):
        published = date(2024, 1, 1).toordinal()

        indices = sample_indices(np.array([published]), published, published + 500, 2024, 180)

        self.assertEqual(indices.tolist(), [0])
