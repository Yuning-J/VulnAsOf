import csv
from itertools import count
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from experiments.kev_truth_audit import write_sheets
from experiments.kev_truth_audit_units import AuditUnit


class AuditSheetTests(unittest.TestCase):
    def test_blind_sheets_share_identical_context_in_distinct_orders_without_hidden_fields(self):
        cve = 'CVE-2026-0001'
        records = {cve: {'cna': {
            'providerMetadata': {'shortName': 'vendor'},
            'descriptions': [{'lang': 'en', 'value': 'Example description.'}],
            'references': [{'url': 'https://example.test/advisory'}],
            'affected': [{'vendor': 'Vendor', 'product': 'Product 0', 'versions': [{'version': '1.0'}],
                          'tier': 99, 'cpes': ['example']}],
            'kev_listing_date': '2026-10-01',
        }}}
        units = []
        for position in range(6):
            units.append(AuditUnit(cve, ('a', 'vendor', f'product{position}'), True, False, True, 2, 1))
        titles = {units[0].triple: 'Product Zero'}
        exact_fields = ('unit_id', 'cve', 'part', 'vendor', 'product', 'cpe_title', 'description',
                        'reference_urls', 'cna_adp_affected_entries', 'affected', 'evidence_url',
                        'affected_versions', 'notes')
        with TemporaryDirectory() as directory:
            destination = Path(directory)
            ids = count(10)

            write_sheets(destination, units, records, titles, ids.__next__)
            first_fields, first = read_sheet(destination, 1)
            second_fields, second = read_sheet(destination, 2)

            self.assertEqual(first_fields, exact_fields)
            self.assertEqual(second_fields, exact_fields)
            self.assertEqual(len(first), len(units))
            self.assertCountEqual(first, second)
            self.assertNotEqual(first, second)
            for row in first:
                self.assertEqual(row['description'], 'Example description.')
                self.assertEqual(json.loads(row['reference_urls']), ['https://example.test/advisory'])
                self.assertEqual(json.loads(row['cna_adp_affected_entries']), [{
                    'source': 'cna', 'vendor': 'Vendor', 'product': 'Product 0', 'versions': [{'version': '1.0'}],
                }])
                self.assertEqual(row['cpe_title'], 'Product Zero' if row['product'] == 'product0' else '')
                self.assertTrue(all(not row[field] for field in exact_fields[-4:]))


def read_sheet(destination, annotator):
    with (destination / f'sheet_annotator_{annotator}.csv').open(newline='') as handle:
        reader = csv.DictReader(handle)
        return tuple(reader.fieldnames), list(reader)
