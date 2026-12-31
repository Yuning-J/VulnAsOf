import csv
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from experiments.kev_truth_audit_score import agreement, score_sheets
from experiments.kev_truth_audit_units import ANNOTATOR_FIELDS, KEY_FIELDS, UNIT_FIELDS
from experiments.matching_inputs import load_final_truth
from vulnasof.signals.files import write_csv


CVE = 'CVE-2026-0001'


class AuditScoreTests(unittest.TestCase):
    def test_incomplete_or_invalid_sheet_refuses_to_create_destination(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / 'score'
            for invalid in ('', 'maybe', 'YES'):
                with self.subTest(verdict=invalid):
                    paths = write_fixture(root, ('yes', 'no'), ('yes', invalid))

                    with self.assertRaisesRegex(ValueError, 'blank or invalid affected'):
                        score_sheets(*paths, destination)

                    self.assertFalse(destination.exists())

    def test_agreement_is_grouped_and_disagreements_carry_both_evidence_records(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / 'score'
            paths = write_fixture(root, ('yes', 'yes', 'no', 'unclear'), ('yes', 'no', 'no', 'yes'))

            score_sheets(*paths, destination)

            overall, inside, outside = read_table(destination / 'agreement.csv')
            self.assertEqual(overall, {'group': 'overall', 'unit_count': '4', 'raw_agreement': '0.5',
                                       'cohens_kappa': '0.2'})
            self.assertEqual(inside, {'group': 'in_nvd_truth', 'unit_count': '2', 'raw_agreement': '0.5',
                                      'cohens_kappa': '0.0'})
            self.assertEqual(outside['group'], 'outside_nvd_truth')
            self.assertEqual(outside['unit_count'], '2')
            self.assertEqual(outside['raw_agreement'], '0.5')
            self.assertAlmostEqual(float(outside['cohens_kappa']), 1 / 3)
            disagreements = read_table(destination / 'disagreements.csv')
            self.assertEqual([disagreements[0]['unit_id'], disagreements[1]['unit_id']], ['u1', 'u3'])
            self.assertEqual(disagreements[0]['annotator_1_evidence_url'], 'https://one.test/u1')
            self.assertEqual(disagreements[0]['annotator_2_evidence_url'], 'https://two.test/u1')
            self.assertEqual(disagreements[0]['annotator_1_affected_versions'], '1.x')
            self.assertEqual(disagreements[0]['annotator_2_notes'], 'two')

    def test_kappa_is_undefined_for_empty_or_single_category_agreement(self):
        self.assertEqual(agreement([]), (None, None))
        self.assertEqual(agreement([('yes', 'yes')]), (1.0, None))

    def test_adjudication_adds_and_removes_explicit_verdicts_and_preserves_unclear_units(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / 'score'
            paths = write_fixture(root, ('yes', 'yes', 'no', 'yes', 'no'), ('no', 'unclear', 'yes', 'no', 'no'))
            truth = root / 'truth.jsonl'
            other_cve = 'CVE-2026-0099'
            unobserved = ('a', 'vendor', 'unobserved')
            baseline = [(CVE, [triple(0), triple(1), triple(4), unobserved]), (other_cve, [unobserved])]
            truth.write_text(''.join(json.dumps(row) + '\n' for row in baseline))
            adjudication = root / 'adjudication.csv'
            write_csv(adjudication, ('unit_id', 'affected'), [
                ('u0', 'no'), ('u1', 'unclear'), ('u2', 'yes'), ('u3', 'unclear'),
            ])

            score_sheets(*paths, destination, adjudication_path=adjudication, truth_path=truth)

            self.assertEqual(load_final_truth(destination / 'corrected_truth.jsonl'), {
                CVE: {triple(1), triple(2), triple(4), unobserved},
                other_cve: {unobserved},
            })
            self.assertEqual(read_table(destination / 'truth_changes_by_tier.csv'), [
                {'tier': '1', 'added': '0', 'removed': '1'},
                {'tier': '2', 'added': '0', 'removed': '0'},
                {'tier': '3', 'added': '1', 'removed': '0'},
            ])

    def test_scoring_accepts_affected_context_larger_than_default_csv_limit(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / 'score'
            paths = write_fixture(root, ('yes',), ('yes',), context='x' * 405_000)

            score_sheets(*paths, destination)

            self.assertEqual(read_table(destination / 'agreement.csv')[0]['raw_agreement'], '1.0')

    def test_scoring_refuses_existing_destination(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / 'score'
            destination.mkdir()
            paths = write_fixture(root, ('yes',), ('yes',))

            with self.assertRaises(FileExistsError):
                score_sheets(*paths, destination)

            self.assertEqual(list(destination.iterdir()), [])


def triple(position):
    return 'a', 'vendor', f'product{position}'


def write_fixture(root, first, second, *, context=''):
    first_path, second_path, key_path = root / 'first.csv', root / 'second.csv', root / 'key.csv'
    first_rows, second_rows, key_rows = [], [], []
    for position, (left, right) in enumerate(zip(first, second, strict=True)):
        unit_id = f'u{position}'
        identity = (unit_id, CVE, *triple(position))
        first_rows.append((*identity, left, f'https://one.test/{unit_id}', '1.x', 'one', context))
        second_rows.append((*identity, right, f'https://two.test/{unit_id}', '2.x', 'two', context))
        key_rows.append((*identity, int(position in (0, 1, 4)), 0, 1, 1, min(position + 1, 3)))
    sheet_fields = (*UNIT_FIELDS, *ANNOTATOR_FIELDS, 'cna_adp_affected_entries')
    write_csv(first_path, sheet_fields, first_rows)
    write_csv(second_path, sheet_fields, reversed(second_rows))
    write_csv(key_path, KEY_FIELDS, key_rows)
    return first_path, second_path, key_path


def read_table(path):
    with path.open(newline='') as handle:
        return list(csv.DictReader(handle))
