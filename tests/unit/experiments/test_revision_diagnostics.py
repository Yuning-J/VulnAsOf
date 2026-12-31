"""Offline fixtures for the four revision diagnostics."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import numpy as np

from experiments.cna_breakdown import OTHER, cna_identifiers, grouped_counts
from experiments.epss_listing_event_study import EpssPanel, STRATA, delay_stratum
from experiments.revision_inference import CONTRASTS, RULES, gate_and_signs, scaled_hits
from experiments.tie_and_scorer_sensitivity import (
    SEEDS, Replay, Tickets, catalogue_day, decision_priorities, inventory_day, random_ranks,
)
from support.builders import decision_view
from support.decision_chain_builders import LAST, fixture_run, release_fixture
from vulnasof.engine.run import make_run
from vulnasof.policies.ranking import decision_priorities as archived_priorities


class TieTests(unittest.TestCase):
    def test_key_changes_only_tied_scores(self):
        view = decision_view()
        view = replace(view, published=np.array([7, 8, 6, 9]))
        expected = archived_priorities(view, 3, 9.0)
        for name, values in decision_priorities(view).items():
            np.testing.assert_array_equal(values, expected[name])
        for rule, order in (('newest', [2, 1, 0, 3]), ('oldest', [2, 0, 1, 3])):
            rankings = decision_priorities(view, ties=rule)
            for policy in ('EPSS', 'CVSS-any', 'CVSS-CNA'):
                np.testing.assert_array_equal(np.argsort(-rankings[policy]), order)
            for name in ('FIFO', 'Newest-first', 'KEV-first-Two-tier'):
                np.testing.assert_array_equal(rankings[name], expected[name])
        for seed in SEEDS:
            permutation = np.random.default_rng(seed).permutation(4)
            ranks = random_ranks(4, seed)
            expected_order = [2]
            for col in permutation:
                if col in (0, 1):
                    expected_order.append(int(col))
            expected_order.append(3)
            for policy in ('EPSS', 'CVSS-any'):
                ranked = decision_priorities(view, ties=ranks)[policy]
                np.testing.assert_array_equal(np.argsort(-ranked), expected_order)

    def test_catalogue_column_keys_survive_restriction_and_a_wider_key(self):
        view = replace(decision_view(), columns=np.array([22, 5, 8, 4]))
        ranks = random_ranks(100, 4)
        ranked = decision_priorities(view, ties=ranks)
        np.testing.assert_array_equal(np.argsort(-ranked['CVSS-NIST']), np.argsort(-ranks[view.columns]))
        self.assertEqual(int(ranked['CVSS-any'].argmax()), 2)
        self.assertEqual(int(ranked['CVSS-any'].argmin()), 3)

    def test_two_tier_orders_critical_any_first_and_keeps_listed_prefix(self):
        view = replace(decision_view(), published=np.array([7, 8, 6, 9]))
        oldest = decision_priorities(view, ties='oldest')
        np.testing.assert_array_equal(np.argsort(-oldest['Two-tier']), [0, 1, 2, 3])
        np.testing.assert_array_equal(np.argsort(-decision_priorities(view)['Two-tier']), [1, 0, 2, 3])

    def test_only_ties_across_the_selection_boundary_count(self):
        scores = np.array([9, 9, 8, 8, 8, 7])
        audit = Tickets()
        audit.observe(scores, np.arange(6), np.array([0, 1, 2, 3]))
        self.assertEqual(audit.share, 2 / 4)
        audit.observe(scores, np.arange(6), np.array([1, 0]))
        audit.observe(scores, np.arange(6), np.arange(6))
        self.assertEqual(audit.share, 2 / 12)

    def test_listed_prefix_ignores_the_changed_tie_order_in_both_designs(self):
        with TemporaryDirectory() as directory:
            reader = release_fixture(Path(directory), publications=(0, 1, 2, 3),
                                     listed=np.array([LAST, LAST, 0, 0]), dated_cvss=(90, 90, 95, 89))
            view = reader.view(LAST)
        prefix = decision_priorities(view)['Two-tier']
        priorities = decision_priorities(view, ties='oldest')
        blocks = priorities['Two-tier'] - priorities['FIFO']
        run = make_run(4, 'Two-tier', 0.15, 'inflow', 'primary', -1)
        arm = Replay('Two-tier', 'oldest', None, [run], Tickets())
        catalogue_day(arm, view, priorities, prefix, blocks, 1)
        np.testing.assert_array_equal(run.remediation_days, [0, LAST, 0, 0])
        self.assertEqual(arm.tickets.spent, 0)
        entries = dict(enumerate(reader.catalog['published']))
        local = fixture_run(reader, entries, entries)
        arm = Replay('Two-tier', 'oldest', None, [local], Tickets())
        inventory_day(arm, view, priorities, prefix, blocks, np.arange(4), [(0, 1)])
        np.testing.assert_array_equal(local.remediation, [0, LAST, 0, 0])
        self.assertEqual(arm.tickets.spent, 0)


class DelayTests(unittest.TestCase):
    def test_stratum_endpoints(self):
        for day, expected in ((1, 0), (7, 0), (8, 1), (30, 1), (31, 2)):
            self.assertEqual(delay_stratum(day), STRATA[expected])
        with self.assertRaises(ValueError):
            delay_stratum(0)

    def test_publication_close_file_membership_and_model_change(self):
        metadata = []
        for day in range(11, 16):
            metadata.append({'day': day, 'source_day': day if day != 12 else 11,
                             'model_version': 'a' if day < 14 else 'b'})
        scores = np.full((5, 4), 0.7)
        scores[2] = [0.0, -1, 0.6, 0.9]
        panel = EpssPanel(scores, metadata, np.arange(4), np.array([13, 11, 12, 14]), np.array([15, 15, 15, 15]))
        row = panel.series_row(np.arange(4), -2)
        self.assertEqual((row['at_risk'], row['scored'], row['crossed_cves']), (3, 2, 3))
        self.assertEqual(row['scored_share'], 2 / 3)
        self.assertEqual(row['median'], 0.3)
        self.assertEqual(row['ge_0.5'], 0.5)
        self.assertEqual(panel.series_row(np.arange(4), -3)['scored'], 0)
        self.assertEqual(panel.series_row(np.arange(4), 1)['at_risk'], 0)

    def test_random_mean_keeps_fractional_counts(self):
        hits = {}
        for seed in SEEDS:
            hits['EPSS', 'random', seed] = np.array([seed == 0, seed % 2 == 0], dtype=np.int64)
        counts, scale = scaled_hits(hits, 'EPSS', 'random')
        np.testing.assert_array_equal(counts / scale, [0.05, 0.5])


class GroupingTests(unittest.TestCase):
    def test_primary_top_ten_and_all_other_assigners(self):
        publication = {}
        names = {}
        for index in range(11):
            for number in range(index + 1):
                key = f'{index}/{number}'
                names[key] = f'Name {index}'
                publication[key] = {'named': True, 'combined': True, 'cpe': False, 'purl': False}
        names['retrieval only'] = 'New CNA'
        rows = grouped_counts(names, publication, {'retrieval only': 'matched', '10/0': 'no_dated_dictionary_target'})
        self.assertEqual(len(rows), 12)
        self.assertEqual(rows[0]['cna'], 'Name 10')
        self.assertEqual(rows[0]['no_dated_dictionary_target'], 1)
        self.assertEqual((rows[-2]['cna'], rows[-2]['kev'], rows[-2]['matched']), (OTHER, 1, 1))
        self.assertEqual((rows[-1]['kev'], rows[-1]['eligible']), (66, 2))

    def test_cpe_and_purl_are_separate(self):
        container = {'affected': [{'product': 'example', 'packageURL': 'pkg:npm/example'}]}
        self.assertEqual(cna_identifiers(container), (False, True))
        container = {'cpeApplicability': [{'nodes': [{'cpeMatch': [{'criteria': 'cpe:2.3:a:v:p:*:*:*:*:*:*:*:*'}]}]}]}
        self.assertEqual(cna_identifiers(container), (True, False))


class GateTests(unittest.TestCase):
    def test_strict_lower_bound_each_required_cell(self):
        rows = []
        for design in ('inventory', 'catalogue'):
            for rule in RULES:
                for stratum in ('all', STRATA[0]):
                    for left, right in CONTRASTS:
                        rows.append({'design': design, 'stratum': stratum, 'left': left, 'right': right,
                                     'tie_rule': rule, 'difference': 0.02, 'lower': 0.01})
        self.assertEqual(gate_and_signs(rows)['branch'], 'A')
        for row in rows:
            row['lower'] = 0.0
            needed = (row['design'] == 'inventory' and row['tie_rule'] != 'newest' and row['right'] == 'EPSS'
                      and (row['left'] == 'CVSS-any' or (row['left'] == 'CVSS-CNA' and row['stratum'] == 'all')))
            self.assertEqual(gate_and_signs(rows)['branch'], 'B' if needed else 'A')
            row['lower'] = 0.01
