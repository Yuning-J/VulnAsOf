"""Verify the fixed allowance's calibration window and daily increments."""
import unittest

import numpy as np

from experiments.decision_chain_executable_allowance import (
    ACCRUAL_LAST, CALIBRATION_FIRST, count_2023_affected, pre_replay_tickets,
)
from experiments.decision_chain_inputs import FIRST, SAMPLE_LAST
from support.product_builders import configuration


class PreReplayAllowanceTests(unittest.TestCase):
    def test_2023_count_uses_year_end_and_counts_a_cve_once_per_inventory(self):
        widget = ('a', 'vendor', 'widget')
        toolkit = ('a', 'vendor', 'toolkit')
        publications = [CALIBRATION_FIRST - 1, CALIBRATION_FIRST, SAMPLE_LAST, FIRST]
        both = configuration('widget') + configuration('toolkit')
        configurations = [
            (0, [(CALIBRATION_FIRST - 1, both)]),
            (1, [(CALIBRATION_FIRST, both), (FIRST, [])]),
            (2, [(SAMPLE_LAST, None), (FIRST, both)]),
            (3, [(FIRST, both)]),
        ]
        owners = {widget: ['both', 'widget'], toolkit: ['both']}

        counts = count_2023_affected(publications, configurations, owners)

        self.assertEqual(counts, {'both': 1, 'widget': 1})

    def test_fixed_allowance_floors_at_daily_rate_and_stops_after_accrual(self):
        elapsed = ACCRUAL_LAST - FIRST

        tickets = pre_replay_tickets(3650, ACCRUAL_LAST + 2)

        self.assertEqual(tickets[:5].tolist(), [0, 1, 2, 1, 2])
        self.assertEqual(int(tickets.sum()), 3 * elapsed // 2)
        self.assertGreater(tickets[elapsed], 0)
        self.assertEqual(tickets[-2:].tolist(), [0, 0])

    def test_zero_a0_offers_no_tickets(self):
        tickets = pre_replay_tickets(0, ACCRUAL_LAST + 2)

        self.assertFalse(np.any(tickets))
