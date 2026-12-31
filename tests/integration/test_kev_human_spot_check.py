import csv
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from experiments.kev_human_spot_check import (
    HUMAN_FIELDS, MAPPING_FIELDS, human_sheet_rows, sample_units, score, wilson_95,
)
from experiments.kev_truth_audit_units import ANNOTATOR_FIELDS, UNIT_FIELDS
from vulnasof.signals.files import write_csv


class HumanSpotCheckSampleTests(unittest.TestCase):
    def test_all_edits_and_random_draw_from_the_remaining_units(self):
        population = []
        for number in range(12):
            population.append(f'original-{number}')
        edited = {'original-0', 'original-2', 'original-9'}
        mapping = sample_units(population, edited, 4, 20261213)
        self.assertEqual(mapping, sample_units(population, edited, 4, 20261213))

        groups = {'edited': set(), 'random': set()}
        ids = []
        originals = []
        for human_id, unit_id, group in mapping:
            groups[group].add(unit_id)
            ids.append(human_id)
            originals.append(unit_id)
        self.assertEqual(groups['edited'], edited)
        self.assertEqual(len(groups['random']), 4)
        self.assertTrue(groups['random'] <= set(population) - edited)
        self.assertEqual(len(set(originals)), 7)
        self.assertEqual(ids, ['H001', 'H002', 'H003', 'H004', 'H005', 'H006', 'H007'])
        self.assertTrue(set(ids).isdisjoint(population))
        self.assertNotEqual(originals, sorted(originals, key=population.index))
        self.assertNotEqual(edited, set(originals[:3]))
        self.assertNotEqual(edited, set(originals[-3:]))

    def test_only_public_context_and_blank_annotation_columns_reach_csv(self):
        row = {'unit_id': 'private-unit', 'cve': 'CVE-2026-0001', 'part': 'a',
               'vendor': 'vendor', 'product': 'product', 'cpe_title': 'Product',
               'description': 'Public, verbatim description.',
               'reference_urls': '["https://example.test/advisory"]',
               'tier': '3', 'in_nvd_truth': '1', 'admitted_either': '1',
               'admitted_terminal': '0', 'inventory_count': '22',
               'affected': 'yes', 'evidence_url': 'private-evidence',
               'affected_versions': 'private-versions', 'notes': 'private-notes',
               'cna_adp_affected_entries': 'extra-context', 'group': 'edited'}
        with TemporaryDirectory() as directory:
            sheet = Path(directory) / 'sheet.csv'
            write_csv(sheet, HUMAN_FIELDS, human_sheet_rows([('H001', 'private-unit', 'edited')],
                                                          {'private-unit': row}))
            with sheet.open(newline='') as handle:
                reader = csv.DictReader(handle)
                self.assertEqual(reader.fieldnames, [
                    'unit_id', 'cve', 'part', 'vendor', 'product', 'cpe_title', 'description',
                    'reference_urls', 'affected', 'evidence_url', 'affected_versions', 'notes',
                ])
                self.assertEqual(list(reader), [{
                    'unit_id': 'H001', 'cve': row['cve'], 'part': row['part'], 'vendor': row['vendor'],
                    'product': row['product'], 'cpe_title': row['cpe_title'],
                    'description': row['description'], 'reference_urls': row['reference_urls'],
                    'affected': '', 'evidence_url': '', 'affected_versions': '', 'notes': '',
                }])


class HumanSpotCheckScoreTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        root = Path(directory)
        self.sheet = root / 'sheet.csv'
        self.mapping = root / 'mapping.csv'
        self.adjudication = root / 'adjudication.csv'
        self.evidence = root / 'evidence.csv'
        self.write_fixture()

    def write_fixture(self, *, first_verdict='yes', drop_last=False):
        pairs = [(first_verdict, 'yes'), ('no', 'no'), ('unclear', 'no'),
                 ('yes', 'no'), ('no', 'yes'), ('unclear', 'unclear')]
        sheet, mapping, adjudication, evidence = [], [], [], []
        for position, (human, reference) in enumerate(pairs, 1):
            human_id, unit_id = f'H{position:03d}', f'original-{position}'
            identity = (f'CVE-2026-{position:04d}', 'a', 'vendor', 'product')
            sheet.append((human_id, *identity, 'Product', 'Description', '[]',
                          human, f'https://example.test/human/{position}', '', ''))
            mapping.append((human_id, unit_id, 'edited' if position <= 3 else 'random'))
            adjudication.append((unit_id, reference))
            evidence.append((unit_id, *identity, reference, f'https://example.test/reference/{position}'))
        if drop_last:
            sheet.pop()
        write_csv(self.sheet, HUMAN_FIELDS, sheet)
        write_csv(self.mapping, MAPPING_FIELDS, mapping)
        write_csv(self.adjudication, ('unit_id', 'affected'), adjudication)
        write_csv(self.evidence, (*UNIT_FIELDS, *ANNOTATOR_FIELDS[:2]), evidence)

    def test_refuses_empty_or_whitespace_verdicts(self):
        for empty in ('', '  '):
            with self.subTest(empty=empty):
                self.write_fixture(first_verdict=empty)
                with self.assertRaisesRegex(ValueError, 'Empty affected verdict for H001'):
                    score(self.sheet, self.mapping, self.adjudication, self.evidence)

    def test_refuses_a_missing_unit(self):
        self.write_fixture(drop_last=True)
        with self.assertRaisesRegex(ValueError, 'exactly the human IDs'):
            score(self.sheet, self.mapping, self.adjudication, self.evidence)

    def test_agreement_kappa_intervals_disagreements_and_edit_support(self):
        result = score(self.sheet, self.mapping, self.adjudication, self.evidence)
        for group, total, matches, kappa in (('overall', 6, 3, 0.25), ('edited', 3, 2, 0.5),
                                             ('random', 3, 1, 0.0)):
            with self.subTest(group=group):
                metrics = result['agreement'][group]
                self.assertEqual(metrics['units'], total)
                self.assertEqual(metrics['matches'], matches)
                self.assertAlmostEqual(metrics['raw_agreement'], matches / total)
                self.assertAlmostEqual(metrics['cohens_kappa'], kappa)
                low, high = metrics['agreement_wilson_95']
                self.assertLess(low, matches / total)
                self.assertGreater(high, matches / total)
        low, high = result['agreement']['overall']['agreement_wilson_95']
        self.assertAlmostEqual(low, 0.1876163, places=6)
        self.assertAlmostEqual(high, 0.8123837, places=6)
        self.assertEqual(result['edited_support'], {'supported': 2, 'total': 3})
        self.assertEqual(len(result['disagreements']), 3)
        self.assertEqual(result['disagreements'][0], {
            'human_id': 'H003', 'group': 'edited', 'unit_id': 'original-3',
            'human_affected': 'unclear', 'adjudicated_affected': 'no',
            'human_evidence_url': 'https://example.test/human/3',
            'prior_human_evidence_url': 'https://example.test/reference/3',
        })

    def test_wilson_interval_for_unanimous_results(self):
        self.assertAlmostEqual(wilson_95(0, 10)[0], 0)
        self.assertAlmostEqual(wilson_95(0, 10)[1], 0.277533, places=6)
        self.assertAlmostEqual(wilson_95(10, 10)[0], 0.722467, places=6)
        self.assertAlmostEqual(wilson_95(10, 10)[1], 1)
