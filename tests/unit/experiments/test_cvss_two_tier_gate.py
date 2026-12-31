"""Synthetic fixtures for the fixed CVSS-any versus Two-tier gate."""
import unittest

import numpy as np

from experiments.cvss_two_tier_diagnostics import continuous_queue
from experiments.cvss_two_tier_gate import decide_gate, inventory_aligned_outcomes
from experiments.decision_chain_inputs import FIRST, LAST, PUBLICATION_LAST


class FollowUpTests(unittest.TestCase):
    def test_inventory_aligned_requires_the_cohort_and_strictly_later_listing_by_close(self):
        published = np.array([FIRST - 1, FIRST, FIRST, FIRST, FIRST, PUBLICATION_LAST,
                              PUBLICATION_LAST + 1, FIRST, FIRST])
        listings = np.array([FIRST + 1, FIRST - 1, FIRST, FIRST + 61, LAST + 1, LAST,
                             LAST, 0, LAST])
        remediation = np.array([FIRST, FIRST, FIRST, FIRST + 60, FIRST, LAST - 1, LAST - 1, FIRST, LAST])

        outcomes = inventory_aligned_outcomes(remediation, published, listings)

        np.testing.assert_array_equal(np.flatnonzero(outcomes.labelled), [3, 5, 8])
        np.testing.assert_array_equal(np.flatnonzero(outcomes.addressable), [3, 5, 8])
        np.testing.assert_array_equal(np.flatnonzero(outcomes.preempted), [3, 5])


class GateTests(unittest.TestCase):
    def test_both_point_and_lower_bound_must_be_strictly_positive(self):
        for point, lower, expected in ((0.03, 0.01, 'pass'), (0.03, 0, 'fail'), (0.03, -0.01, 'fail'),
                                       (0, 0.01, 'fail'), (-0.03, 0.01, 'fail')):
            with self.subTest(point=point, lower=lower):
                cell = {'score_clock': 'day_of', 'follow_up': 'inventory_aligned', 'cohort': 'holdout',
                        'capacity': 0.15, 'difference': point, 'lower_95': lower}

                self.assertEqual(decide_gate([cell]), (expected, cell))

    def test_positive_descriptive_cells_cannot_rescue_the_gate(self):
        deciding = {'score_clock': 'day_of', 'follow_up': 'inventory_aligned', 'cohort': 'holdout',
                    'capacity': 0.15, 'difference': -0.01, 'lower_95': -0.02}
        positive = {**deciding, 'difference': 0.05, 'lower_95': 0.01}
        cells = [{**positive, 'capacity': 0.20}, {**positive, 'follow_up': 'sixty_day'},
                 {**positive, 'score_clock': 'snapshot'}, {**positive, 'cohort': '2024'}, deciding]

        self.assertEqual(decide_gate(cells), ('fail', deciding))


class QueueTests(unittest.TestCase):
    def test_queue_includes_decision_day_fixes_and_gates_rejections_and_pauses(self):
        published = np.array([9, 10, 11, 12, 13, 16, 11])
        rejections = np.array([0, 0, 12, 0, 0, 0, 11])
        remediation = np.array([0, 12, 0, 0, 13, 0, 0])

        queue = continuous_queue(published, rejections, [(3, 13, 15)], remediation, 10, 15)

        np.testing.assert_array_equal(queue, [1, 2, 2, 1, 0, 1])
