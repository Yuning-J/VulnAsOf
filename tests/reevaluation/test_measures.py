"""Hand-derived threshold, tie and paired-interval expectations."""
import unittest

import numpy as np

from vulnasof.reevaluation.measures import budget_selection, paired_intervals, relationship_intervals, selection_counts, threshold_selection, tie_bounds


class MeasuresTests(unittest.TestCase):
    def test_threshold_includes_boundary_and_excludes_missing(self):
        scores = np.array([-.1, .021, .022, .023, np.nan])

        selected = threshold_selection(scores, .022)

        np.testing.assert_array_equal(selected, [False, False, True, True, False])

    def test_effort_uses_ceiling_and_oldest_then_identifier_for_ties(self):
        scores = np.array([9.8, 9.8, 9.8, -1])
        published = np.array([2, 1, 1, 0])
        identifiers = np.array(['C', 'B', 'A', 'D'])

        selected = budget_selection(scores, published, identifiers, .26)

        np.testing.assert_array_equal(selected, [False, True, True, False])

    def test_newest_first_tie_rule_and_missing_rank_last(self):
        scores = np.array([.1, .1, -1])

        selected = budget_selection(scores, np.array([1, 2, 3]), np.array(['A', 'B', 'C']), .3, oldest_first=False)

        np.testing.assert_array_equal(selected, [False, True, False])

    def test_zero_effort_selects_nothing(self):
        selected = budget_selection(np.array([1]), np.array([1]), np.array(['A']), 0)

        self.assertEqual(int(selected.sum()), 0)

    def test_tie_bounds_count_unselected_positive_alternatives(self):
        scores = np.array([10, 9, 9, 9, 8])
        selected = np.array([True, True, False, False, False])
        positives = np.array([True, False, True, True, False])

        bounds = tie_bounds(scores, selected, positives)

        self.assertEqual((bounds['minimum'], bounds['maximum'], bounds['tie_seats']), (1, 2, 1))

    def test_no_positives_produces_undefined_coverage(self):
        counts = selection_counts(np.array([True]), np.array([False]))

        self.assertIsNone(counts['coverage'])
        self.assertEqual(counts['efficiency'], 0)

    def test_identical_selections_have_zero_paired_intervals(self):
        selected = np.array([True, False, True])
        positives = np.array([True, True, True])

        intervals = paired_intervals(np.array([738886, 738893, 738900]), positives, selected, selected, draws=200)

        self.assertEqual(intervals['coverage']['low'], 0)
        self.assertEqual(intervals['coverage']['high'], 0)

    def test_invalid_effort_is_rejected(self):
        with self.assertRaises(ValueError):
            budget_selection(np.array([1]), np.array([1]), np.array(['A']), 1.1)

    def test_perfect_monotonic_relationship_has_unit_bootstrap_correlation(self):
        scores = np.array([0., 1., 2., 3., 4., 5.])
        published = np.array([738886, 738886, 738893, 738893, 738900, 738900])

        intervals = relationship_intervals(scores, scores * 2, published, 2, 4, draws=200)

        self.assertEqual(intervals['spearman']['low'], 1)
        self.assertEqual(intervals['spearman']['high'], 1)
        self.assertEqual(intervals['kappa']['low'], 1)

    def test_inclusive_epss_cutoff_survives_float32_storage(self):
        scores = np.array([float(np.float32(.022)), float(np.float32(.02199))])

        selected = threshold_selection(scores, np.float32(.022))

        np.testing.assert_array_equal(selected, [True, False])
