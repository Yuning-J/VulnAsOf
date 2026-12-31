import unittest

import numpy as np

from vulnasof.evaluation.outcomes import fixed_followup_outcomes, summarize_fixed_followup


class FixedFollowupTests(unittest.TestCase):
    def test_listing_on_day_sixty_and_followup_ending_on_last_day_are_included(self):
        remediation_days = np.array([159])
        listing_days = np.array([160])
        published_days = np.array([100])

        measurements = summarize_fixed_followup(remediation_days, listing_days, published_days, 160, np.array([True]), 60)

        self.assertEqual(measurements['eligible_cves'], 1)
        self.assertEqual(measurements['labelled'], 1)
        self.assertEqual(measurements['coverage'], 1.0)

    def test_incomplete_followup_excludes_even_an_already_listed_cve(self):
        measurements = summarize_fixed_followup(np.array([105]), np.array([110]), np.array([101]), 160, np.array([True]), 60)

        self.assertEqual(measurements['eligible_cves'], 0)
        self.assertEqual(measurements['labelled'], 0)
        self.assertIsNone(measurements['coverage'])

    def test_listing_after_day_sixty_is_not_a_fixed_followup_label(self):
        measurements = summarize_fixed_followup(np.array([150]), np.array([161]), np.array([100]), 200, np.array([True]), 60)

        self.assertEqual(measurements['eligible_cves'], 1)
        self.assertEqual(measurements['labelled'], 0)
        self.assertIsNone(measurements['coverage'])

    def test_exposure_ends_at_each_cves_day_sixty(self):
        outcomes = fixed_followup_outcomes(np.array([0, 190]), np.array([110, 130]), np.array([100, 120]), 200, 60)

        np.testing.assert_array_equal(outcomes.exposure_days, [50, 50])
        np.testing.assert_array_equal(outcomes.censored, [True, True])

    def test_publication_day_listing_is_labelled_but_not_addressable(self):
        measurements = summarize_fixed_followup(np.array([100]), np.array([100]), np.array([100]), 160, np.array([True]), 60)

        self.assertEqual(measurements['labelled'], 1)
        self.assertEqual(measurements['addressable'], 0)
        self.assertIsNone(measurements['coverage'])

    def test_listing_before_publication_is_outside_the_followup_interval(self):
        measurements = summarize_fixed_followup(np.array([100]), np.array([99]), np.array([100]), 160, np.array([True]), 60)

        self.assertEqual(measurements['eligible_cves'], 1)
        self.assertEqual(measurements['labelled'], 0)
