from itertools import combinations
import unittest

import numpy as np

from vulnasof.policies.ranking import top_columns
from vulnasof.reference.ranking import oracle_priorities
from support.builders import decision_view


class OraclePriorityTests(unittest.TestCase):
    def test_cached_total_order_preserves_label_epss_and_identifier_ties_on_every_subset(self):
        view = decision_view()
        label_days = np.array([12, 12, 0, 11])
        expected_order = (3, 1, 0, 2)

        priorities = oracle_priorities(view, label_days)

        for size in range(5):
            for subset in combinations(range(4), size):
                backlog = np.array(subset, dtype=np.int32)
                expected = []
                for column in expected_order:
                    if column in subset:
                        expected.append(column)
                for capacity in range(5):
                    with self.subTest(subset=subset, capacity=capacity):
                        chosen = top_columns(priorities, backlog, capacity)
                        np.testing.assert_array_equal(np.sort(chosen), np.sort(expected[:capacity]))
