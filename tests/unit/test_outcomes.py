from dataclasses import FrozenInstanceError
import unittest

import numpy as np

from vulnasof.engine.capacity import fixed_capacity, inflow_capacity
from vulnasof.evaluation.bootstrap import holm_adjust, paired_interval
from vulnasof.evaluation.outcomes import frontier_thresholds, listing_lag_mask, per_cve_outcomes, summarize


class OutcomeTests(unittest.TestCase):
    def test_inflow_uses_previous_28_days_with_bankers_rounding(self):
        publications = np.full(70, 100)

        capacities = inflow_capacity(publications, 100, 129, 0.2)

        self.assertEqual(capacities[0], 0)
        self.assertEqual(capacities[1], 0)
        self.assertEqual(capacities[28], 0)
        self.assertEqual(capacities[29], 0)

    def test_inflow_rounds_one_and_half_to_two_and_excludes_current_arrivals(self):
        publications = np.full(210, 100)

        capacities = inflow_capacity(publications, 100, 129, 0.2)

        self.assertEqual(capacities[0], 0)
        self.assertEqual(capacities[1], 2)
        self.assertEqual(capacities[28], 2)
        self.assertEqual(capacities[29], 0)

    def test_fixed_capacity_floors_fractional_daily_budget(self):
        capacities = fixed_capacity(19, 3, 0.2)

        np.testing.assert_array_equal(capacities, [1, 1, 1])

    def test_only_labels_after_publication_are_addressable(self):
        measurements = summarize(np.array([0, 0, 0]), np.array([9, 10, 11]), np.array([10, 10, 10]), 20, np.ones(3, dtype=bool))

        self.assertEqual(measurements['addressable'], 1)

    def test_coverage_requires_remediation_strictly_before_label(self):
        measurements = summarize(np.array([11, 12, 0]), np.array([12, 12, 12]), np.array([10, 10, 10]), 20, np.ones(3, dtype=bool))

        self.assertEqual(measurements['coverage'], 1 / 3)

    def test_exposure_is_zero_before_label_and_censored_at_horizon(self):
        outcomes = per_cve_outcomes(np.array([11, 15, 0, 30]), np.full(4, 12), np.full(4, 10), 20)

        np.testing.assert_array_equal(outcomes.exposure_days, [0, 3, 8, 8])
        np.testing.assert_array_equal(outcomes.censored, [False, False, True, True])

    def test_listing_lag_buckets_include_both_endpoints(self):
        lags = np.array([-1, 0, 1, 7, 8, 30, 31, 90, 91])
        expected = {'le_0': [0, 1], '1_7': [2, 3], '8_30': [4, 5], '31_90': [6, 7], 'gt_90': [8]}

        for bucket, positions in expected.items():
            with self.subTest(bucket=bucket):
                selected = np.flatnonzero(listing_lag_mask(lags, bucket))

                np.testing.assert_array_equal(selected, positions)

    def test_frontier_reports_first_observed_crossing_without_interpolation(self):
        crossings = frontier_thresholds([0.02, 0.05, 0.2], [0.1, 0.4, 0.6], [0.25, 0.5, 0.75])

        self.assertEqual(crossings, [0.05, 0.2, None])

    def test_week_bootstrap_keeps_cvEs_from_a_publication_week_together(self):
        differences = np.array([1.0, -1.0, 1.0, -1.0])

        point, lower, upper, _ = paired_interval(differences, np.ones(4, dtype=bool), np.array([8, 9, 15, 16]), 'coverage', 'week', 100, 7)

        self.assertEqual((point, lower, upper), (0.0, 0.0, 0.0))

    def test_holm_adjustment_is_monotone_in_sorted_probabilities(self):
        adjusted = holm_adjust([0.04, 0.01, 0.03])

        np.testing.assert_allclose(adjusted, [0.06, 0.03, 0.06])

    def test_outcome_fields_are_frozen_and_named(self):
        outcomes = per_cve_outcomes(np.array([11]), np.array([12]), np.array([10]), 20)

        with self.assertRaises(FrozenInstanceError):
            outcomes.exposure_days = np.array([100])

        self.assertTrue(outcomes.preempted[0])
