"""Checks for the cohort ranking, admission accounting and paired analyses."""
from dataclasses import replace
from datetime import date
import unittest

import numpy as np

from experiments.epss_cohort import COHORT_POLICIES, decision_priorities, midrank_percentiles
from experiments.revision_admission_flow import admission_counts
from experiments.revision_batch3_statistics import disjoint_windows, paired_candidates, pearson_statistic
from tests.support.builders import decision_view
from vulnasof.policies.ranking import decision_priorities as archived_priorities


class CohortRankingTests(unittest.TestCase):
    def test_missing_scores_are_last_and_zero_is_scored(self):
        view = replace(decision_view(), epss=np.array([0.0, -1, 0.9, -1]))
        for name in COHORT_POLICIES:
            priorities = decision_priorities(view, 3, 9.0)
            order = np.argsort(-priorities[name])
            self.assertEqual(set(order[:2]), {0, 2})
            self.assertEqual(list(order[2:]), [3, 1])
            self.assertEqual(np.argmax(priorities['KEV-first-' + name]), 3)

    def test_absent_file_ignores_carried_scores_for_both_cohort_policies(self):
        view = decision_view()
        priorities = decision_priorities(view, 3, 9.0, file_present=False)
        for name in COHORT_POLICIES:
            np.testing.assert_array_equal(priorities[name], priorities['Newest-first'])
        np.testing.assert_array_equal(priorities['EPSS'], archived_priorities(view, 3, 9.0)['EPSS'])
        np.testing.assert_array_equal(midrank_percentiles(np.full(3, -1), np.arange(3)), [-1, -1, -1])

    def test_half_ties_and_unscored_members_excluded_from_group_size(self):
        scores = np.array([0.9, 0.4, -1, 0.1, 0.4, 0.4])
        groups = np.array([2, 2, 2, 2, 2, 3])
        np.testing.assert_allclose(midrank_percentiles(scores, groups), [.875, .5, -1, .125, .5, .5])

    def test_percentile_ties_use_newest_then_lexical_identifier(self):
        view = replace(decision_view(), epss=np.full(4, .2))
        priorities = decision_priorities(view, 3, 9.0)
        for name in COHORT_POLICIES:
            self.assertEqual(list(np.argsort(-priorities[name])), [3, 1, 0, 2])

    def test_monday_to_sunday_week_differs_from_publication_day(self):
        monday = date(2024, 1, 1).toordinal()
        view = replace(decision_view(monday + 7), published=monday + np.array([0, 6, 7, 7]),
                       epss=np.array([.8, .7, .6, .5]))
        priorities = decision_priorities(view, 3, 9.0)
        # The leaders of both weeks tie at .75, and the later Monday wins.
        self.assertEqual(list(np.argsort(-priorities['EPSS-cohort'])), [2, 0, 3, 1])
        self.assertEqual(list(np.argsort(-priorities['EPSS-cohort-day'])), [2, 1, 0, 3])

    def test_existing_priorities_are_identical(self):
        view = decision_view()
        archived = archived_priorities(view, 3, 9.0)
        extended = decision_priorities(view, 3, 9.0)
        self.assertEqual(len(extended), len(archived) + 4)
        for name, expected in archived.items():
            np.testing.assert_array_equal(extended[name], expected, strict=True)

    def test_inventory_restriction_does_not_change_the_reference_population(self):
        view = replace(decision_view(), published=np.array([1, 1, 8, 8]), epss=np.array([.3, .2, .5, .8]))
        keep = np.array([True, False, True, False])
        priorities = decision_priorities(view, 3, 9.0, relevant=keep)
        for name in COHORT_POLICIES:
            self.assertGreater(priorities[name][0], priorities[name][1])


class RevisionAccountingTests(unittest.TestCase):
    def test_listing_day_is_late_for_an_admission_or_a_ticket(self):
        rows = []
        for rule, union, before, after in ((3, 1, 0, 4), (5, 1, 0, 2), (0, 1, 0, 5), (1, 1, 2, 0)):
            rows.append({'publication': 1, 'listing': 5, 'either': rule, 'either+llm': union,
                         'either/P/dated': before, 'either+llm/P/dated': after})
        counts = admission_counts(rows, 'P')
        self.assertEqual(counts['rules_later'], 1)
        self.assertEqual(counts['added_timely'], 2)
        for field in ('ticketed', 'unticketed', 'other_gained', 'displaced', 'net'):
            self.assertEqual(counts[field], 1)

    def test_strict_release_boundary_and_first_candidate(self):
        day = date(2026, 8, 14).toordinal()
        hit = [('a', 'vendor', 'product')]
        record = {'cve': 'one', 'day': day, 'kev': True, 'truth_count': 1, 'truth': hit,
                  'predictions': {'llm-select': hit, 'description-candidates': hit, 'candidate-top1': []}}
        patterns = paired_candidates([record, dict(record, day=day + 1, cve='two')])
        self.assertEqual(patterns['KEV 2023–2026'], {(1, 1, 0, 0): 2})
        self.assertEqual(patterns['After release'], {(1, 1, 0, 0): 1})
        self.assertEqual(patterns['KEV after release'], patterns['After release'])

    def test_pearson_refits_the_common_rate_for_each_table(self):
        positives = np.array([4, 4])
        tables = np.array([[1, 3], [0, 2], [3, 3]])
        np.testing.assert_allclose(pearson_statistic(positives, tables), [2, 8 / 3, 0])

    def test_overlaps_use_original_successive_dates_and_open_left_endpoint(self):
        rows = []
        for day in (1, 28, 57, 87):
            rows.append((date.fromordinal(day), 1, 0))
        retained, dropped = disjoint_windows(rows)
        self.assertEqual(retained, rows[2:])
        self.assertEqual((dropped[0]['overlap_days'], dropped[1]['overlap_days']), (3, 1))
