"""Small offline fixtures for version selection, truth projection and archive agreement."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from experiments.decision_chain_inputs import inventory_index, project_truth
from experiments.version_filter_check import compare_archive
from experiments.version_filter_inputs import (
    Versions, admits, check_index, choose_versions, dictionary_fields, inventory_truth, owned_matches,
    version_field, version_key,
)
from experiments.version_filter_report import distribution, effect

PRODUCT = ('a', 'vendor', 'widget')
OTHER = ('o', 'vendor', 'system')


def criterion(version='*', product=PRODUCT, vulnerable=True, **bounds):
    criteria = 'cpe:2.3:' + ':'.join(product) + f':{version}:*:*:*:*:*:*:*'
    return {'product': list(product), 'criteria': criteria, 'vulnerable': vulnerable, **bounds}


class DictionaryTests(unittest.TestCase):
    def test_natural_order_preserves_components_and_breaks_spelling_ties(self):
        self.assertLess(version_key('1.9'), version_key('1.10'))
        self.assertLess(version_key('1.10'), version_key('1.10.0'))
        self.assertLess(version_key('2a9'), version_key('2A11'))
        self.assertEqual(version_key('B2'), version_key('b2'))
        self.assertLess(version_key('01'), version_key('1'))
        self.assertEqual(choose_versions(['*', '1.9', '-', '1.10']), Versions('fixed', '1.10', '1.9'))

    def test_only_eligible_created_names_are_decoded(self):
        chunk = (b'{"products":[{"cpe":{"created":"2023-12-31T23:59:59","cpeName":"eligible","deprecated":true}},'
                 b'{"cpe":{"created":"2024-01-01T00:00:00","cpeName":"too-late"}}]}')
        self.assertEqual(list(dictionary_fields(chunk)), [(b'2023-12-31', 'eligible'), (None, None)])

    def test_literal_escapes_do_not_split_a_field_or_become_wildcards(self):
        match = criterion(r'1\:0\*', ('a', r'ven\:dor', 'widget'))
        field = version_field(match['criteria'])
        self.assertEqual(field, r'1\:0\*')
        self.assertEqual(choose_versions([field]), Versions('fixed', '1:0*', '1:0*'))
        self.assertTrue(admits(match, '1:0*'))

    def test_no_candidate_or_unorderable_candidate_keeps_the_product(self):
        for fields, reason in (([], 'no_version'), (['*', '-'], 'no_version'), (['1', '2.*'], 'unorderable')):
            with self.subTest(fields=fields):
                choice = choose_versions(fields)
                self.assertEqual(choice, Versions(reason))
                match = criterion('3', versionEndExcluding='4')
                self.assertTrue(admits(match, choice.highest))
                self.assertTrue(admits(match, choice.lowest))
                self.assertFalse(admits(criterion(vulnerable=False), choice.highest))


class AdmissionTests(unittest.TestCase):
    def test_all_inclusive_and_exclusive_edges(self):
        for field, expected in (
            ('versionStartIncluding', [False, True, True]), ('versionStartExcluding', [False, False, True]),
            ('versionEndIncluding', [True, True, False]), ('versionEndExcluding', [True, False, False]),
        ):
            with self.subTest(field=field):
                match = criterion(**{field: '1.10'})
                self.assertEqual([admits(match, v) for v in ('1.9', '1.10', '1.11')], expected)

    def test_exact_any_na_and_combined_constraints(self):
        self.assertTrue(admits(criterion(), '5'))
        self.assertFalse(admits(criterion('-'), '5'))
        self.assertTrue(admits(criterion('5'), '5'))
        self.assertFalse(admits(criterion('5'), '5.0'))
        self.assertFalse(admits(criterion('5', versionEndExcluding='5'), '5'))
        self.assertFalse(admits(criterion(versionEndExcluding=r'6.70\(build.2\)'), '6.70(build.2)'))
        self.assertTrue(admits(criterion(versionStartIncluding=r'6.70\(build.2\)'), '6.70(build.2)'))
        interval = criterion(versionStartExcluding='3', versionEndIncluding='5')
        self.assertEqual([admits(interval, v) for v in ('3', '4', '5', '6')], [False, True, True, False])

    def test_unfiltered_projection_matches_primary_and_filter_uses_any_vulnerable_alternative(self):
        owners = inventory_index({'first': [PRODUCT], 'second': [PRODUCT, OTHER], 'third': [OTHER]})
        roots = [{'operator': 'AND', 'matches': [criterion('1'), criterion(product=OTHER, vulnerable=False)],
                  'children': [{'matches': [criterion('3'), criterion('3')], 'children': []}]}]
        matches = []
        for product, match in owned_matches(roots, owners):
            matches.append((4, product, match))
        matches.append((7, OTHER, criterion('2', OTHER)))
        matches.append((7, PRODUCT, criterion('1')))
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'truth.jsonl'
            path.write_text(json.dumps(['one', [PRODUCT]]) + '\n' + json.dumps(['two', [PRODUCT, OTHER]]) + '\n')
            expected, _ = project_truth(path, {'one': 4, 'two': 7}, owners)
        self.assertEqual(inventory_truth(matches, owners), expected)
        self.assertEqual(inventory_truth(matches, owners, {PRODUCT: None, OTHER: None}), expected)
        filtered = inventory_truth(matches, owners, {PRODUCT: '3', OTHER: '2'})
        self.assertEqual(filtered, {'first': {4: None}, 'second': {4: None, 7: None}, 'third': {7: None}})
        self.assertEqual(inventory_truth(matches, owners, {PRODUCT: '2', OTHER: '1'}), {})


class VerificationTests(unittest.TestCase):
    def test_pooled_effect_uses_pair_counts_and_changes_are_paired_before_the_median(self):
        cells = {}
        for variant, counts in (('unfiltered', [(1, 4), (2, 4), (9, 12)]),
                                ('highest', [(2, 2), (1, 4), (7, 10)])):
            for name, (extra, total) in zip(('a', 'b', 'c'), counts, strict=True):
                cells[name, 'Two-tier', variant] = {
                    'addressable': total, 'dated_fixes': 0, 'snapshot_fixes': extra,
                }
            cells['Pooled', 'Two-tier', variant] = {
                'addressable': sum(total for extra, total in counts),
                'dated_fixes': 0, 'snapshot_fixes': sum(extra for extra, total in counts),
            }
        row = distribution(cells, ['a', 'b', 'c'], 'Two-tier', 'highest')
        self.assertEqual(row[2:], ['+70.00', '+25.00 to +100.00', '3/3', '+62.50', '-5.00', '+2.50'])
        self.assertIsNone(effect({'addressable': 0}))

    def test_history_requires_the_complete_matching_addition(self):
        roots = [{'matches': [criterion('1')], 'children': []}]
        addition = {'kind': 'CPE Configuration', 'action': 'Added', 'new': roots, 'error': None}
        with closing(sqlite3.connect(':memory:')) as db:
            db.execute('CREATE TABLE configurations(column_id, modified, value)')
            db.execute('CREATE TABLE events(column_id, created, details)')
            db.execute('INSERT INTO events VALUES (1, ?, ?)', ('2026-10-26T23:00', json.dumps([addition])))
            self.assertEqual(check_index(db, 1, roots), 'complete_history')
            with self.assertRaises(ValueError):
                check_index(db, 1, [])
            db.execute('INSERT INTO events VALUES (1, ?, ?)', ('2026-10-27', 'unreadable'))
            with self.assertRaises(ValueError):
                check_index(db, 1, roots)

    def test_archive_comparison_rejects_even_small_mismatches_missing_and_duplicate_rows(self):
        rows = [{'arm': 'a', 'coverage': 0.1, 'other': None}]
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'archive.csv'
            path.write_text('arm,coverage,other\na,0.1,\n')
            self.assertEqual(compare_archive(path, rows, ('arm',)), 1)
            for body in ('a,0.100000000000001,\n', 'b,0.1,\n', 'a,0.1,\na,0.1,\n'):
                with self.subTest(body=body), self.assertRaises(ValueError):
                    path.write_text('arm,coverage,other\n' + body)
                    compare_archive(path, rows, ('arm',))
