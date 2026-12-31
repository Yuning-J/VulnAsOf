"""Eligibility and multiplicity in shared publication-week draws."""
import unittest

import numpy as np

from vulnasof.evaluation.bootstrap import draw_medians


class InventoryBootstrapTests(unittest.TestCase):
    def test_week_draw_excludes_inventory_entries_with_zero_addressable_cases(self):
        denominators = np.array([[0, 1], [2, 0], [1, 0]])
        numerators = np.array([[[0, 1]], [[2, 0]], [[0, 0]]])
        inventory_indices = np.array([0, 1, 1, 2])
        week_weights = np.array([2, 0])

        medians, size = draw_medians(denominators, numerators, inventory_indices, week_weights)

        self.assertEqual(size, 3)
        np.testing.assert_array_equal(medians, [1.0])
