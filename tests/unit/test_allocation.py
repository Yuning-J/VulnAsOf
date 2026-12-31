import unittest

import numpy as np

from experiments.evaluate_allocation import fixed_frontier, select_setting
from vulnasof.policies.allocation import DynamicQuota, allocate, candidate_orders
from vulnasof.policies.ranking import decision_priorities, top_columns
from vulnasof.signals.decision_view import DecisionView


class AllocationTests(unittest.TestCase):
    def setUp(self):
        self.view = DecisionView(12, np.arange(6), np.array(list('ABCDEF')), np.array([12, 11, 10, 7, 6, 5]),
                                 np.arange(6), np.tile([99, 93, 90, 87, 75, 62], (4, 1)).T,
                                 np.array([.1, .2, .8, .9, .7, .98]), np.zeros(6), np.zeros(6, dtype=int),
                                 np.array([False, False, False, False, False, True]), 'test')
        self.orders = candidate_orders(self.view)

    def test_full_quota_matches_original_policy_for_every_capacity(self):
        original = decision_priorities(self.view, 3, 9.0)['Two-tier']
        for backlog in (np.arange(6), np.array([1, 2, 4, 5])):
            for capacity in range(7):
                chosen, _ = allocate(self.orders, backlog, self.view.kev, capacity, 100)
                np.testing.assert_array_equal(np.sort(chosen), np.sort(top_columns(original, backlog, capacity)))

    def test_dynamic_uses_only_visible_kev_and_preserves_the_prefix_floor(self):
        chosen, prefix = allocate(self.orders, np.arange(6), self.view.kev, 3, DynamicQuota(70, 0.75))
        self.assertEqual((list(chosen), prefix), ([0, 1, 5], 2))
        invisible = np.zeros(6, dtype=bool)
        chosen, prefix = allocate(self.orders, np.arange(6), invisible, 3, DynamicQuota(70, 0.75))
        self.assertEqual((list(chosen), prefix), ([0, 1, 2], 3))

    def test_selection_preserves_development_coverage_before_minimizing_exposure(self):
        reference = {'coverage': .5, 'mean_exposure': 10}
        rows = [dict(reference, minimum_first_percent=90, displacement_penalty=0),
                dict(coverage=.49, mean_exposure=1, minimum_first_percent=50, displacement_penalty=0),
                dict(coverage=.51, mean_exposure=8, minimum_first_percent=70, displacement_penalty=.75)]
        self.assertEqual(select_setting(reference, rows), rows[2])

    def test_frontier_discards_dominated_and_duplicate_coverage_points(self):
        rows = [{'quota': cap, 'coverage': c, 'mean_exposure': e}
                for cap, c, e in ((0, .2, 5), (10, .3, 5), (20, .3, 6), (100, .5, 8))]
        self.assertEqual(fixed_frontier(rows), [rows[1], rows[3]])
