"""Verify the tie adjustment in the policy association."""
import math
import unittest

import numpy as np

from experiments.decision_chain_executable_inference import kendall_tau_b


class KendallAssociationTests(unittest.TestCase):
    def test_tau_b_adjusts_for_ties_in_both_rankings(self):
        quality = np.array([1, 1, 2, 3])
        field_timing = np.array([1, 2, 2, 1])

        tau = kendall_tau_b(quality, field_timing)

        self.assertAlmostEqual(float(tau), -1 / math.sqrt(20))
