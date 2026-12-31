"""Verify the weighting, endpoint and queue transformations on small inputs."""
from types import SimpleNamespace
import unittest

import numpy as np

from experiments.decision_chain_inputs import FIRST, LAST, PUBLICATION_LAST
from experiments.replay_design_bridge import (
    BRIDGE_SEED, catalogue_arm, pair_weights, pooled_coverage, pooled_queue, pooled_runs,
)


class ReplayDesignBridgeTests(unittest.TestCase):
    def test_distinct_cves_have_one_total_vote_across_inventory_pairs(self):
        pairs = [
            ('a', 'common', FIRST, 1, 0),
            ('b', 'common', FIRST, 0, 1),
            ('b', 'rare', FIRST + 7, 1, 0),
        ]
        weights, count = pair_weights(pairs)
        np.testing.assert_array_equal(weights, [0.5, 0.5, 1.0])
        self.assertEqual(count, 2)

        days = np.array([FIRST, FIRST, FIRST + 7])
        cvss = np.array([1, 0, 1])
        two_tier = np.array([0, 1, 0])
        weighted = pooled_coverage(days, cvss, two_tier, weights, BRIDGE_SEED)
        unweighted = pooled_coverage(days, cvss, two_tier, np.ones(3), BRIDGE_SEED)
        self.assertEqual(weighted['cvss_any_coverage'], 0.75)
        self.assertEqual(weighted['two_tier_coverage'], 0.25)
        self.assertEqual(weighted['difference'], 0.5)
        self.assertEqual(weighted['interval_95'], [0, 1])
        self.assertEqual(unweighted['difference'], 1 / 3)

    def test_saved_schedules_are_scored_only_on_addressable_endpoint_members(self):
        names = np.array(['keep', 'other', 'same_day', 'late_publication', 'late_listing'])
        published = np.array([FIRST, FIRST, FIRST, PUBLICATION_LAST + 1, FIRST])
        listings = np.array([FIRST + 1, FIRST + 2, FIRST, LAST, LAST + 1])
        reader = SimpleNamespace(catalog={'published': published, 'identifiers': names}, listings=listings)
        schedules = {'CVSS-any': np.array([FIRST, 0, FIRST, 0, FIRST]),
                     'Two-tier': np.array([FIRST + 1, FIRST, FIRST, 0, 0])}
        full, _ = catalogue_arm(reader, schedules, BRIDGE_SEED)
        restricted, rows = catalogue_arm(reader, schedules, BRIDGE_SEED, set(names) - {'other'} | {'unknown'})

        self.assertEqual(full['addressable'], 2)
        self.assertEqual(full['difference'], 0)
        self.assertEqual(restricted['addressable'], 1)
        self.assertEqual(restricted['difference'], 1)
        self.assertEqual(rows[0][:4], ('keep', '2024-01-01', 1, 0))

    def test_pool_keeps_earliest_alert_and_issues_tickets_on_prior_admissions(self):
        alerts = {'a': dict.fromkeys(range(93), FIRST + 1),
                  'b': {0: FIRST + 2, 93: FIRST + 2}, 'unsampled': {94: FIRST}}
        entries = pooled_queue(('b', 'empty', 'a'), alerts)
        self.assertEqual(len(entries), 94)
        self.assertEqual(entries[0], FIRST + 1)
        self.assertEqual(entries[93], FIRST + 2)
        self.assertNotIn(94, entries)

        cvss, two_tier = pooled_runs(entries, np.full(95, FIRST), FIRST, FIRST + 30)
        expected_tickets = np.zeros(31)
        expected_tickets[3:30] = 1
        for run in (cvss, two_tier):
            np.testing.assert_array_equal(run.columns, np.arange(94))
            np.testing.assert_array_equal(run.entries, [FIRST + 1] * 93 + [FIRST + 2])
            np.testing.assert_array_equal(run.tickets, expected_tickets)
        cvss.remediation[0] = FIRST + 3
        self.assertEqual(two_tier.remediation[0], 0)
