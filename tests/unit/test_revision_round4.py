"""Small paired fixtures for the three exploratory replay checks."""
from types import SimpleNamespace
import unittest

import numpy as np

from experiments.decision_chain_inputs import FIRST
from experiments.revision_round4 import overlap_counts
from experiments.revision_round4_admissions import covered_pairs, gain_rows, partition, split_entries
from experiments.revision_round4_delay import ARMS, CONTRASTS, delayed_indicators, model_changes


class OverlapTests(unittest.TestCase):
    def test_pair_identity_includes_inventory_and_misses(self):
        dated = {('a', 'one'): 1, ('b', 'one'): 0, ('a', 'two'): 1, ('a', 'three'): 1, ('a', 'four'): 0}
        oracle = {('a', 'one'): 0, ('b', 'one'): 1, ('a', 'two'): 1, ('a', 'three'): 0, ('a', 'four'): 0}
        self.assertEqual(overlap_counts(dated, oracle), (3, 2, 1, 2, 1, 1.5, 0.5))

    def test_missing_uncovered_pair_is_a_roster_error(self):
        with self.assertRaisesRegex(ValueError, 'rosters'):
            overlap_counts({'one': 1, 'two': 0}, {'one': 1})

    def test_no_oracle_coverage_has_undefined_ratios(self):
        self.assertEqual(overlap_counts({'one': 1}, {'one': 0}), (1, 0, 0, 1, 0, None, None))


class AdmissionTests(unittest.TestCase):
    def test_equal_and_later_model_days_do_not_change_rules(self):
        rules = {1: 4, 2: 5, 3: 6, 4: 7}
        model = {1: 2, 2: 5, 3: 8, 5: 1}
        earlier, additional, union, changes = split_entries(rules, model)
        self.assertEqual(changes, {1: 'moved forward', 5: 'new'})
        self.assertEqual(earlier, {1: 2, 2: 5, 3: 6, 4: 7})
        self.assertEqual(additional, {1: 4, 2: 5, 3: 6, 4: 7, 5: 1})
        self.assertEqual(union, {1: 2, 2: 5, 3: 6, 4: 7, 5: 1})
        self.assertEqual(rules, {1: 4, 2: 5, 3: 6, 4: 7})

    def test_added_timely_is_reference_specific_and_rule_day_can_equal_listing(self):
        reader = SimpleNamespace(catalog={'published': np.full(5, FIRST), 'identifiers': list('ABCDE')},
                                 listings=np.full(5, FIRST + 3))
        rules = {'one': {0: FIRST + 3, 1: FIRST + 2}, 'two': {}}
        model = {'one': dict.fromkeys(range(5), FIRST), 'two': {0: FIRST + 3}}
        truth = {'one': {0, 1, 2}, 'two': {0}}
        _, totals, counts, timely = partition(reader, rules, model, truth, {0, 1, 2, 3})
        self.assertEqual(totals, {'rules': 2, 'union': 6, 'model_only': 4})
        self.assertEqual(timely, {('one', 'A'): 'moved forward', ('one', 'C'): 'new'})
        self.assertEqual(counts['moved forward'], {'pairs': 2, 'within_reference': 2, 'added_timely': 1})
        self.assertEqual(counts['new'], {'pairs': 4, 'within_reference': 2, 'other_product': 1,
                                         'no_verifiable_product': 1, 'added_timely': 1})

    def test_unused_allowance_is_matched_to_the_union_ticket_day(self):
        records = {('a', 'one'): {'either+llm/P/dated': FIRST + 1, 'either': FIRST + 2, 'listing': FIRST + 2},
                   ('b', 'one'): {'either+llm/P/dated': FIRST + 1, 'either': FIRST, 'listing': FIRST + 2}}
        days = {('P', 'a'): ([2, 1], [0, 1]), ('P', 'b'): ([1, 3], [1, 1])}
        rows = gain_rows(records, 'P', set(records), days)
        self.assertEqual(rows[0][4:], (1, 1, 0, 0, 1))
        self.assertEqual(rows[1][4:], (3, 1, 2, 1, 0))


class CompletionTests(unittest.TestCase):
    def test_strict_slack_boundary_and_absent_ticket(self):
        records = {'early': {'ticket': 6, 'listing': 10}, 'equal': {'ticket': 7, 'listing': 10},
                   'late': {'ticket': 8, 'listing': 10}, 'none': {'ticket': 0, 'listing': 10},
                   'same_day': {'ticket': 10, 'listing': 10}, 'after': {'ticket': 11, 'listing': 10}}
        self.assertEqual(covered_pairs(records, 'ticket', 3), {'early'})
        self.assertEqual(covered_pairs(records, 'ticket', 0), {'early', 'equal', 'late'})
        self.assertFalse(covered_pairs(records, 'ticket', 7))

    def test_terminal_and_oracle_interactions_use_their_own_clock_differences(self):
        dates = {'publication': FIRST, 'listing': FIRST + 7,
                 'either/Two-tier/dated': 0, 'either/Two-tier/snapshot': FIRST + 4,
                 'snapshot/Two-tier/dated': FIRST + 1, 'snapshot/Two-tier/snapshot': FIRST + 5,
                 'terminal/Two-tier/dated': 0, 'terminal/Two-tier/snapshot': FIRST + 3}
        indicators = delayed_indicators({('sample', 'one'): dates}, 3)
        flags = []
        for arm in ARMS:
            flags.append(indicators['primary', 'sample', arm]['one'][2])
        self.assertEqual(np.dot(CONTRASTS['interaction_terminal'], flags), 1)
        self.assertEqual(np.dot(CONTRASTS['interaction_oracle'], flags), -1)
        self.assertEqual(np.dot(CONTRASTS['field_timing_r_snapshot'], flags), 1)
        self.assertEqual(np.dot(CONTRASTS['total'], flags), 0)

    def test_reapply_delay_to_both_sides_without_changing_ticket_dates(self):
        dates = {'listing': 10, 'either/Two-tier/dated': 6, 'either+llm/Two-tier/dated': 7,
                 'either/CVSS-any/dated': 0, 'either+llm/CVSS-any/dated': 6}
        records = {('sample', 'one'): dates}
        self.assertEqual(model_changes(records, 3), [(3, 'Two-tier', 1, 0, 0, 1, -1),
                                                    (3, 'CVSS-any', 0, 1, 1, 0, 1)])
        self.assertEqual(model_changes(records, 0)[0], (0, 'Two-tier', 1, 1, 0, 0, 0))
