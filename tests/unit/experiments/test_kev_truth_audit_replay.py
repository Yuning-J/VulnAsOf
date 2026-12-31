"""Check reference edits and replay input validation on synthetic audit CSVs."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from experiments.kev_truth_audit_replay import build_variants, read_adjudication, replay_audit
from experiments.kev_truth_audit_units import KEY_FIELDS
from vulnasof.signals.files import write_csv


FIRST_CLUSTER = 'CVE-2025-0001'
SECOND_CLUSTER = 'CVE-2025-0002'
OTHER_CVE = 'CVE-2025-0003'
REMOVED = ('a', 'vendor', 'removed')
ADDED = ('a', 'vendor', 'added')
UNCLEAR = ('a', 'vendor', 'unclear')


class AuditReferenceTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.key = self.root / 'key.csv'
        self.adjudication = self.root / 'adjudication.csv'
        write_csv(self.key, KEY_FIELDS, [
            ('u1', FIRST_CLUSTER, *REMOVED, 1, 1, 0, 1, 1),
            ('u2', FIRST_CLUSTER, *UNCLEAR, 1, 0, 0, 1, 2),
            ('u3', SECOND_CLUSTER, *ADDED, 0, 0, 1, 1, 3),
            ('u4', SECOND_CLUSTER, *UNCLEAR, 0, 1, 0, 1, 3),
            ('u5', OTHER_CVE, *ADDED, 0, 1, 0, 1, 3),
            ('u6', OTHER_CVE, *UNCLEAR, 1, 0, 0, 1, 2),
        ])

    def test_directional_and_cluster_variants_preserve_unclear_membership(self):
        truth = {FIRST_CLUSTER: frozenset({REMOVED, UNCLEAR}), SECOND_CLUSTER: frozenset(),
                 OTHER_CVE: frozenset({UNCLEAR})}
        write_csv(self.adjudication, ('unit_id', 'affected'), [
            ('u1', 'no'), ('u2', 'unclear'), ('u3', 'yes'), ('u4', 'unclear'), ('u5', 'yes'), ('u6', 'yes'),
        ])
        key, adjudications = read_adjudication(self.key, self.adjudication)

        variants, edits, counts = build_variants(truth, key, adjudications, [FIRST_CLUSTER, SECOND_CLUSTER])

        self.assertEqual(variants, {
            'baseline': {FIRST_CLUSTER: {REMOVED, UNCLEAR}, SECOND_CLUSTER: set(), OTHER_CVE: {UNCLEAR}},
            'audited': {FIRST_CLUSTER: {UNCLEAR}, SECOND_CLUSTER: {ADDED}, OTHER_CVE: {ADDED, UNCLEAR}},
            'removals_only': {FIRST_CLUSTER: {UNCLEAR}, SECOND_CLUSTER: set(), OTHER_CVE: {UNCLEAR}},
            'additions_only': {FIRST_CLUSTER: {REMOVED, UNCLEAR}, SECOND_CLUSTER: {ADDED}, OTHER_CVE: {ADDED, UNCLEAR}},
            f'audited_without_{FIRST_CLUSTER}': {FIRST_CLUSTER: {REMOVED, UNCLEAR}, SECOND_CLUSTER: {ADDED},
                                                OTHER_CVE: {ADDED, UNCLEAR}},
            f'audited_without_{SECOND_CLUSTER}': {FIRST_CLUSTER: {UNCLEAR}, SECOND_CLUSTER: set(),
                                                 OTHER_CVE: {ADDED, UNCLEAR}},
            'audited_without_clusters': {FIRST_CLUSTER: {REMOVED, UNCLEAR}, SECOND_CLUSTER: set(),
                                         OTHER_CVE: {ADDED, UNCLEAR}},
        })
        self.assertEqual(truth, variants['baseline'])
        self.assertEqual(edits, [('u1', FIRST_CLUSTER, *REMOVED, '1', 'removed'),
                                 ('u3', SECOND_CLUSTER, *ADDED, '3', 'added'),
                                 ('u5', OTHER_CVE, *ADDED, '3', 'added')])
        self.assertEqual(counts, {1: {'removed': 1}, 2: {}, 3: {'added': 2}})

    def test_adjudication_rejects_unit_id_absent_from_key(self):
        write_csv(self.adjudication, ('unit_id', 'affected'), [('foreign-unit', 'yes')])

        with self.assertRaisesRegex(ValueError, 'unit_id set differs from the key'):
            read_adjudication(self.key, self.adjudication)

    def test_existing_destination_is_refused_before_inputs_are_read(self):
        destination = self.root / 'replay'
        destination.mkdir()
        sentinel = destination / 'existing.txt'
        sentinel.write_text('existing contents')

        with self.assertRaisesRegex(FileExistsError, 'Destination already exists'):
            replay_audit(self.adjudication, self.key, destination, release=self.root / 'release',
                         stage2=self.root / 'stage2', decision_chain=self.root / 'decision_chain')

        self.assertEqual(list(destination.iterdir()), [sentinel])
        self.assertEqual(sentinel.read_text(), 'existing contents')
