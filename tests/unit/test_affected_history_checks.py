import csv
import io
import json
from pathlib import Path
import sqlite3
import tarfile
import tempfile
import unittest

from experiments.check_affected_history import expand_coverage, named_pairs, snapshot_check
from vulnasof.sources.cve_record_history import affected_value, encoded
from support.product_builders import configuration


class AffectedHistoryCheckTests(unittest.TestCase):
    def test_coverage_reports_unknown_separately_from_absent(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'counts.csv'
            path.write_text('eligible,nvd,affected,either,nvd_unknown,affected_unknown,either_unknown\n10,2,3,4,5,6,5\n')
            expand_coverage(path)
            with path.open() as handle:
                row = next(csv.DictReader(handle))
            self.assertEqual(int(row['affected_absent']), 1)
            self.assertEqual(float(row['affected_unknown_share']), .6)
            self.assertEqual(float(row['affected_present_among_known_share']), .75)
            self.assertEqual(int(row['either_absent']), 1)

    def test_name_agreement_requires_both_names_and_no_record_cpe_fallback(self):
        roots = configuration('widget')
        entry = {'source': 'cna', 'provider': '', 'affected': {'vendor': 'Vendor, Inc.', 'product': 'Widget', 'defaultStatus': 'affected'}}
        self.assertEqual(named_pairs(roots), named_pairs([entry], True))
        entry['affected']['vendor'] = 'unknown'
        entry['affected']['cpes'] = ['cpe:2.3:a:vendor:widget:*:*:*:*:*:*:*:*']
        self.assertFalse(named_pairs([entry], True))
        entry['affected'].update(vendor='Vendor', defaultStatus='unaffected')
        self.assertFalse(named_pairs([entry], True))

    def test_snapshot_detects_changed_version_status_and_extra_history_record(self):
        with tempfile.TemporaryDirectory() as temporary, sqlite3.connect(':memory:') as connection:
            root = Path(temporary)
            record = {'cveMetadata': {'cveId': 'CVE-2024-0001'}, 'containers': {'cna': {'affected': [{'vendor': 'Vendor', 'product': 'Widget', 'versions': [{'version': '1', 'status': 'affected'}]}]}}}
            archive_path = root / 'snapshot.tar.gz'
            with tarfile.open(archive_path, 'w:gz') as archive:
                data = json.dumps(record).encode()
                member = tarfile.TarInfo('snapshot/cves/2024/0xxx/CVE-2024-0001.json')
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
            connection.execute('CREATE TABLE records(cve TEXT PRIMARY KEY,value TEXT,present INTEGER)')
            connection.execute('INSERT INTO records VALUES (?,?,1)', ('CVE-2024-0001', encoded(affected_value(record))))
            self.assertTrue(snapshot_check(connection, archive_path, root)['agreement'])
            record['containers']['cna']['affected'][0]['versions'][0]['status'] = 'unaffected'
            connection.execute('UPDATE records SET value=?', (encoded(affected_value(record)),))
            with self.assertRaisesRegex(ValueError, 'differs from snapshot'):
                snapshot_check(connection, archive_path, root)
            result = json.loads((root / 'snapshot_check.json').read_text())
            self.assertEqual(result['differing_records'], 1)
            connection.execute('UPDATE records SET present=0')
            connection.execute('INSERT INTO records VALUES (?,?,1)', ('CVE-2024-0002', '[]'))
            with self.assertRaisesRegex(ValueError, 'differs from snapshot'):
                snapshot_check(connection, archive_path, root)
            self.assertEqual(json.loads((root / 'snapshot_check.json').read_text())['history_only_records'], 1)
