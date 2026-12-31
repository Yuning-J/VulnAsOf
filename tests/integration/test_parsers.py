from datetime import date
import gzip
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from vulnasof.signals.files import sha256_file
from vulnasof.sources.evidence import read_reports
from vulnasof.sources.history import index_history
from vulnasof.sources.kev import read_kev
from vulnasof.sources.provenance import verify_provenance
from vulnasof.sources.ssvc import parse_assessments


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.day = date(2024, 1, 1).toordinal()

    def test_exploitation_archive_quarantines_non_cve_identifiers_without_guessing(self):
        path = self.root / 'reports.db'
        connection = sqlite3.connect(path)
        connection.execute('CREATE TABLE exploits(id TEXT, timeStamp TEXT, source TEXT, type TEXT)')
        connection.executemany('INSERT INTO exploits VALUES (?,?,?,?)', [
            ('ADV200006', '2024-01-01', 'researcher', 'exploitation'),
            ('CVE-2024-0001 ', '2024-01-01', 'researcher', 'exploitation'),
            ('CVE-2024-0002', '2024-01-01T00:00:00Z', 'CISA', 'exploitation'),
            ('CVE-2024-0003', '2024-01-01T23:30:00-02:00', 'researcher', 'exploitation'),
            ('CVE-2024-0004', '2024-01-01T23:30:00Z', 'researcher', 'exploitation')])
        connection.commit()
        connection.close()

        reports, exclusions = read_reports(path, self.day)

        self.assertEqual(reports, [('CVE-2024-0004', self.day, 'researcher')])
        self.assertEqual(len(exclusions), 2)

    def test_kev_listing_after_horizon_is_not_read_into_signals(self):
        path = self.root / 'kev.csv'
        path.write_text('cveID,dateAdded\nCVE-2024-0001,2024-01-01\nCVE-2024-0002,2024-01-02\n')

        listings = read_kev(path, self.day)

        self.assertEqual(listings, {'CVE-2024-0001': self.day})

    def test_ssvc_points_preserve_components_and_reject_unknown_values(self):
        assessments = [{'role': 'CISA Coordinator', 'assessed_at': '2024-01-01', 'decision_points': {
            'exploitation': 'active', 'automatable': 'yes', 'technical_impact': 'total'}}]

        observations = parse_assessments(assessments)

        self.assertEqual(observations[0][0:2], (self.day, 35))
        self.assertEqual(observations[0][2]['exploitation'], 'active')

    def test_unknown_ssvc_point_value_is_rejected(self):
        assessments = [{'role': 'CISA Coordinator', 'assessed_at': '2024-01-01', 'decision_points': {'exploitation': 'unexpected'}}]

        with self.assertRaisesRegex(ValueError, 'Unknown SSVC'):
            parse_assessments(assessments)

    def test_history_page_with_a_gap_is_rejected(self):
        path = self.root / '2024-01-01_1.json.gz'
        with gzip.open(path, 'wt') as history_file:
            json.dump({'totalResults': 2, 'startIndex': 1, 'resultsPerPage': 0, 'cveChanges': []}, history_file)

        with self.assertRaisesRegex(ValueError, 'Non-contiguous'):
            connection, _ = index_history(self.root, self.root / 'history.db', {}, self.day)
            connection.close()

    def test_provenance_hash_mismatch_is_rejected(self):
        archive = self.root / 'epss.csv.gz'
        with gzip.open(archive, 'wt') as score_file:
            score_file.write('cve,epss\n')
        provenance = self.root / 'provenance.tsv'
        provenance.write_text('file\tsha256\tbytes\nepss.csv.gz\t' + '0' * 64 + '\t1\n')

        with self.assertRaisesRegex(ValueError, 'differs from provenance'):
            verify_provenance(provenance, [self.root])

    def test_cvss_annotations_do_not_become_score_events(self):
        path = self.root / '2024-01-01_0.json.gz'
        with gzip.open(path, 'wt') as history_file:
            json.dump({'totalResults': 1, 'startIndex': 0, 'resultsPerPage': 1, 'cveChanges': [{'change': {
                'cveId': 'CVE-2024-0001', 'created': '2024-01-01', 'cveChangeId': 'a', 'eventName': 'CVE Modified',
                'sourceIdentifier': 'vendor', 'details': [{'type': 'CVSS V2 Metadata', 'action': 'Added', 'newValue': 'annotation'},
                    {'type': 'CVSS V4.0 Score', 'action': 'Changed', 'oldValue': '8', 'newValue': '9'}]}}]}, history_file)

        connection, failures = index_history(self.root, self.root / 'history.db', {'CVE-2024-0001': 0}, self.day)
        self.addCleanup(connection.close)
        event_count = connection.execute('SELECT COUNT(*) FROM events').fetchone()[0]

        self.assertEqual(event_count, 0)
        self.assertEqual(failures, [])
