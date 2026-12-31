"""Pooled KEV coverage on paired inventories and shared publication weeks."""
import unittest

import numpy as np

from experiments.decision_chain_llm_pooled import pooled_summary


class PooledCoverageTests(unittest.TestCase):
    def test_pooled_difference_weights_each_addressable_pair_once(self):
        denominators = np.array([[1, 1], [2, 4]])
        rules = np.array([[1, 1], [0, 0]])
        union = np.array([[1, 0], [1, 3]])
        numerators = np.stack((rules, union, union - rules), axis=1)

        result = pooled_summary(denominators, numerators, ('rules', 'union', 'change'))

        self.assertEqual(result['addressable_pairs'], 8)
        metrics = result['metrics']
        self.assertEqual(metrics['rules']['pooled'], 2 / 8)
        self.assertEqual(metrics['union']['pooled'], 5 / 8)
        self.assertEqual(metrics['change']['pooled'], 3 / 8)
        self.assertAlmostEqual(metrics['change']['median'], (-1 / 2 + 4 / 6) / 2)
        # Drawing only the second week and a single inventory gives each extreme
        # probability 1/16, so both fall inside the outer 2.5% tails.
        self.assertEqual(metrics['change']['interval_95'], [-1, 3 / 4])

    def test_identical_arms_have_zero_paired_interval(self):
        denominators = np.array([[1, 2], [3, 1]])
        hits = np.array([[0, 2], [1, 0]])
        numerators = np.stack((hits, hits, hits - hits), axis=1)

        metrics = pooled_summary(denominators, numerators, ('rules', 'union', 'change'))['metrics']

        self.assertEqual(metrics['change']['interval_95'], [0, 0])
        self.assertEqual(metrics['change']['zero'], 2)


if __name__ == '__main__':
    unittest.main()
