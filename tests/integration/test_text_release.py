import json
from pathlib import Path
import tempfile
import unittest

from vulnasof.signals.reader import SignalReader
from vulnasof.signals.files import sha256_file, write_json
from experiments.description_fidelity import audit_description_release
from vulnasof.sources.text import parse_text_details, read_snapshot_text
from support.text_builders import text_change, text_release


class TextReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.publication = 738886

    def test_release_lists_and_verifies_all_text_files_under_schema_two(self):
        release, digest = text_release(self.root)

        reader = SignalReader(release, digest)

        self.assertEqual(reader.manifest['schema_version'], 2)
        for filename in ('descriptions.jsonl', 'cwes.jsonl', 'text_trust.jsonl', 'text_reconstruction_failures.jsonl'):
            self.assertIn(filename, reader.manifest['files'])

    def test_description_and_cwe_changes_are_visible_on_the_change_day(self):
        release, digest = text_release(self.root)
        reader = SignalReader(release, digest)

        before = reader.description_facts(self.publication)
        after = reader.description_facts(self.publication + 1)
        cwes_before = reader.cwe_facts(self.publication)
        cwes_after = reader.cwe_facts(self.publication + 1)

        self.assertEqual(before[0], (self.publication, 'alpha'))
        self.assertEqual(after[0], (self.publication + 1, 'beta'))
        self.assertEqual(cwes_before[0], (self.publication, []))
        self.assertEqual(cwes_after[0], (self.publication + 1, ['CWE-79']))
        self.assertNotIn(2, before)
        self.assertEqual(after[2][1], 'snapshot')

    def test_publication_descriptions_include_absence_and_conservative_unknown(self):
        release, digest = text_release(self.root)
        reader = SignalReader(release, digest)

        descriptions = reader.publication_descriptions()

        self.assertEqual(descriptions, ['alpha', 'first', 'snapshot', None])

    def test_removed_description_does_not_reuse_the_previous_text(self):
        release, digest = text_release(self.root)
        reader = SignalReader(release, digest)

        absent = reader.description_facts(self.publication + 1)
        restored = reader.description_facts(self.publication + 3)

        self.assertEqual(absent[1][1], '')
        self.assertEqual(restored[1][1], 'again')

    def test_description_reads_can_move_backwards_without_mutating_prior_facts(self):
        release, digest = text_release(self.root)
        reader = SignalReader(release, digest)
        before = reader.description_facts(self.publication)

        reader.description_facts(self.publication + 3)
        again = reader.description_facts(self.publication)

        self.assertEqual(before, again)
        self.assertEqual(before[0][1], 'alpha')

    def test_text_facts_reject_days_outside_the_release_window(self):
        release, digest = text_release(self.root)
        reader = SignalReader(release, digest)

        with self.assertRaisesRegex(ValueError, 'outside release window'):
            reader.description_facts(self.publication - 1)
        with self.assertRaisesRegex(ValueError, 'outside release window'):
            reader.cwe_facts(self.publication + 4)

    def test_modified_description_file_is_rejected_by_manifest_verification(self):
        release, digest = text_release(self.root)
        with (release / 'descriptions.jsonl').open('a') as descriptions_file:
            descriptions_file.write('tampered\n')

        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            SignalReader(release, digest)

    def test_non_english_snapshot_and_history_descriptions_are_ignored(self):
        snapshot = self.root / 'snapshot.jsonl'
        snapshot.write_text(json.dumps({'cve_id': 'CVE-2024-0001', 'published': '2024-01-01',
                                       'descriptions': [{'lang': 'es', 'value': 'ignorar'}], 'cwe_ids': []}) + '\n')
        change = text_change(2, 'Added', new='ignorar')
        change['details'][0]['lang'] = 'es'

        records = list(read_snapshot_text(snapshot, self.publication))
        details = parse_text_details(change)

        self.assertEqual(records, [('CVE-2024-0001', self.publication, '', [])])
        self.assertEqual(details, [])

    def test_translation_and_evaluator_details_are_not_english_description_changes(self):
        change = text_change(2, 'Changed', old='before', new='after')
        change['details'][0]['type'] = 'Translation'
        change['details'].append({'type': 'Evaluator Description', 'action': 'Added', 'newValue': 'comment'})

        details = parse_text_details(change)

        self.assertEqual(details, [])

    def test_conflicting_snapshot_english_descriptions_fail_at_the_parser(self):
        snapshot = self.root / 'snapshot.jsonl'
        snapshot.write_text(json.dumps({'cve_id': 'CVE-2024-0001', 'published': '2024-01-01',
                                       'descriptions': [{'lang': 'en', 'value': 'one'}, {'lang': 'en', 'value': 'two'}]}) + '\n')

        with self.assertRaisesRegex(ValueError, 'Conflicting English descriptions'):
            list(read_snapshot_text(snapshot, self.publication))

    def test_snapshot_pseudo_cwes_are_absence_instead_of_numeric_assignments(self):
        snapshot = self.root / 'snapshot.jsonl'
        snapshot.write_text(json.dumps({'cve_id': 'CVE-2024-0001', 'published': '2024-01-01',
                                       'descriptions': [], 'cwe_ids': ['NVD-CWE-noinfo', 'NVD-CWE-Other', 'CWE-79']}) + '\n')

        records = list(read_snapshot_text(snapshot, self.publication))

        self.assertEqual(records[0][3], ['CWE-79'])

    def test_schema_two_cannot_omit_a_text_file_from_its_manifest(self):
        release, _ = text_release(self.root)
        manifest_path = release / 'manifest.json'
        manifest = json.loads(manifest_path.read_text())
        del manifest['files']['descriptions.jsonl']
        write_json(manifest_path, manifest)

        with self.assertRaisesRegex(ValueError, 'missing required text signal'):
            SignalReader(release)

    def test_schema_one_remains_readable_for_its_defined_signals(self):
        release, _ = text_release(self.root)
        manifest_path = release / 'manifest.json'
        manifest = json.loads(manifest_path.read_text())
        manifest['schema_version'] = 1
        for filename in ('descriptions.jsonl', 'cwes.jsonl', 'text_trust.jsonl', 'text_reconstruction_failures.jsonl'):
            del manifest['files'][filename]
        write_json(manifest_path, manifest)

        reader = SignalReader(release, sha256_file(manifest_path))

        self.assertEqual(len(reader.view(self.publication).columns), 3)
        with self.assertRaisesRegex(ValueError, 'require release schema 2'):
            reader.publication_descriptions()

    def test_fidelity_audit_counts_tiny_fixture_and_checks_actual_file_digests(self):
        release, digest = text_release(self.root)

        summary = audit_description_release(release, release, digest, self.root / 'snapshot.jsonl',
                                            self.root / 'history', self.root / 'audit')

        self.assertEqual(summary['counts']['cves'], 4)
        self.assertEqual(summary['counts']['received_description_cves'], 1)
        self.assertEqual(summary['counts']['received_description_matches'], 1)
        self.assertEqual(summary['counts']['description_unknown_conservative'], 1)
        self.assertEqual(summary['unchanged_existing_files'], len(SignalReader(release).manifest['files']))
