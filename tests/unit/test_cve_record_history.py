from datetime import date
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest

from experiments.build_affected_history import build_release
from vulnasof.signals.files import sha256_file
from vulnasof.signals.reader import SignalReader
from vulnasof.sources.cve_record_history import BoundedHistory, affected_value, first_rule, index_history, release_points
from support.product_builders import product_release


def record(product='first', published='2024-01-01'):
    return {'cveMetadata': {'cveId': 'CVE-2024-0001', 'datePublished': published},
            'containers': {'cna': {'affected': [{'vendor': 'Acme', 'product': product,
                'defaultStatus': 'unaffected', 'versions': [{'version': '1', 'status': 'affected'}, {'version': '2', 'status': 'unaffected'}]}]}}}


class RecordHistoryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.repo = self.root / 'git'
        self.repo.mkdir()
        self.git('init', '-q')
        self.git('config', 'user.name', 'Offline test')
        self.git('config', 'user.email', 'test@example.invalid')
        self.path = self.repo / 'cves/2024/0xxx/CVE-2024-0001.json'
        self.path.parent.mkdir(parents=True)

    def git(self, *args, **kwargs):
        return subprocess.check_output(['git', '-C', str(self.repo), *args], text=True, **kwargs).strip()

    def commit(self, value, day):
        import os
        self.path.write_text(json.dumps(value))
        self.git('add', '.')
        env = dict(os.environ, GIT_AUTHOR_DATE=day + 'T12:00:00Z', GIT_COMMITTER_DATE=day + 'T12:00:00Z')
        self.git('commit', '-qm', 'fixture', env=env)
        return self.git('rev-parse', 'HEAD')

    def indexed(self, bound):
        connection = sqlite3.connect(':memory:')
        self.addCleanup(connection.close)
        source = index_history(connection, BoundedHistory(self.repo / '.git', bound, bound=bound))
        return connection, source

    def test_publication_commit_and_later_version_keep_statuses(self):
        self.commit(record(), '2024-01-01')
        bound = self.commit(record('second'), '2024-01-03')
        connection, source = self.indexed(bound)
        start = date(2024, 1, 1).toordinal()
        points = release_points(connection, 'CVE-2024-0001', start, start + 9)
        self.assertEqual([(day, value[0]['affected']['product']) for day, value in points], [(start, 'first'), (start + 2, 'second')])
        self.assertEqual(points[0][1][0]['affected']['versions'][1]['status'], 'unaffected')
        self.assertEqual(source['commits_read'], 2)
        self.assertEqual(first_rule(start, start), 'within_7_days')

    def test_late_bulk_import_remains_unknown(self):
        bound = self.commit(record(), '2024-03-01')
        connection, _ = self.indexed(bound)
        start = date(2024, 1, 1).toordinal()
        points = release_points(connection, 'CVE-2024-0001', start, start + 365)
        self.assertEqual(points[0], (start, None))
        self.assertEqual(points[1][0], date(2024, 3, 1).toordinal())
        self.assertEqual(first_rule(points[1][0], start), 'late_import_unknown_before_first')

    def test_adp_added_later_has_its_own_change_day(self):
        value = record()
        self.commit(value, '2024-01-01')
        value['containers']['adp'] = [{'providerMetadata': {'orgId': 'adp'}, 'affected': [{'vendor': 'Other', 'product': 'ADP', 'defaultStatus': 'affected'}]}]
        bound = self.commit(value, '2024-01-02')
        connection, _ = self.indexed(bound)
        points = release_points(connection, 'CVE-2024-0001', date(2024, 1, 1).toordinal(), date(2024, 1, 5).toordinal())
        self.assertEqual([len(value) for _, value in points], [1, 2])
        self.assertEqual(points[1][1][0]['source'], 'adp')

    def test_after_bound_is_refused_without_reading_it(self):
        bound = self.commit(record(), '2024-01-01')
        later = self.commit(record('later'), '2024-01-02')
        from unittest.mock import patch
        original = BoundedHistory.git
        calls = []
        def observed(instance, *args):
            calls.append(args)
            return original(instance, *args)
        with patch.object(BoundedHistory, 'git', observed):
            with self.assertRaisesRegex(ValueError, 'outside the allowed bound'):
                BoundedHistory(self.repo / '.git', later, bound=bound)
        self.assertEqual(calls, [('rev-list', bound)])
        connection, source = self.indexed(bound)
        self.assertEqual(source['clone_head'], later)
        self.assertNotIn('later', connection.execute('SELECT value FROM records').fetchone()[0])

    def test_metadata_only_update_is_not_a_product_change(self):
        value = record()
        self.commit(value, '2024-01-01')
        value['cveMetadata']['dateUpdated'] = '2024-01-02'
        value['containers']['cna']['providerMetadata'] = {'dateUpdated': '2024-01-02'}
        bound = self.commit(value, '2024-01-02')
        _, source = self.indexed(bound)
        self.assertEqual(source['record_versions_read'], 2)
        self.assertEqual(source['product_changes'], 1)

    def test_rejected_without_publication_is_known_committed_empty(self):
        self.assertEqual(affected_value({'cveMetadata': {'cveId': 'CVE-2024-0001'}, 'containers': {}}), [])
        self.assertEqual(first_rule(738886, None), 'publication_missing')

    def test_schema5_preserves_files_and_rejects_modified_products(self):
        bound = self.commit(record(), '2024-01-01')
        connection, source = self.indexed(bound)
        parent_path, digest, _ = product_release(self.root)
        parent = SignalReader(parent_path, digest)
        destination = self.root / 'schema5'
        build_release(parent, destination, connection, source)
        reader = SignalReader(destination)
        self.assertEqual(reader.manifest['schema_version'], 5)
        for name, digest in parent.manifest['files'].items():
            if name != 'affected_products.jsonl':
                self.assertEqual(sha256_file(destination / name), digest)
        self.assertEqual(reader.affected_product_facts(738886)[0][1][0]['affected']['product'], 'first')
        self.assertIsNone(reader.affected_product_facts(738886)[1][1])
        with (destination / 'affected_products.jsonl').open('a') as handle:
            handle.write('modified\n')
        with self.assertRaisesRegex(ValueError, 'digest mismatch: affected_products.jsonl'):
            SignalReader(destination, reader.digest)

    def test_same_day_updates_collapse_and_deletion_becomes_unknown(self):
        self.commit(record(), '2024-01-01')
        self.commit(record('second'), '2024-01-01')
        self.path.unlink()
        self.git('add', '.')
        import os
        env = dict(os.environ, GIT_AUTHOR_DATE='2024-01-03T12:00:00Z', GIT_COMMITTER_DATE='2024-01-03T12:00:00Z')
        self.git('commit', '-qm', 'delete', env=env)
        bound = self.git('rev-parse', 'HEAD')
        connection, _ = self.indexed(bound)
        start = date(2024, 1, 1).toordinal()
        points = release_points(connection, 'CVE-2024-0001', start, start + 4)
        self.assertEqual(len(points), 2)
        self.assertEqual(points[0][1][0]['affected']['product'], 'second')
        self.assertEqual(points[1], (start + 2, None))

    def test_publication_day_uses_utc_offset(self):
        bound = self.commit(record(published='2024-01-02T00:30:00+02:00'), '2024-01-01')
        connection, _ = self.indexed(bound)
        self.assertEqual(connection.execute('SELECT publication FROM records').fetchone()[0], date(2024, 1, 1).toordinal())

    def test_seven_day_rule_boundary_and_before_publication(self):
        self.assertEqual(first_rule(107, 100), 'within_7_days')
        self.assertEqual(first_rule(108, 100), 'late_import_unknown_before_first')
        self.assertEqual(first_rule(99, 100), 'committed_before_publication')
