from datetime import date
from pathlib import Path
import tempfile
import unittest

import numpy as np

from experiments.build_evidence import build_release
from vulnasof.labels.extension import SOURCES, extend_labels
from vulnasof.labels.store import read_labels
from vulnasof.signals.files import sha256_file, verify_release
from vulnasof.signals.reader import SignalReader
from vulnasof.sources.adp_evidence import collect_first_signals, exploitation_values
from vulnasof.sources.cve_record_history import BoundedHistory
from support.evidence_builders import adp_record, commit_record, schema5_release


class EvidenceReleaseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_none_poc_active_use_first_commit_days(self):
        repository = self.root / 'git'
        commit_record(repository, adp_record('none'), '2025-01-01')
        commit_record(repository, adp_record('poc'), '2025-01-03')
        bound = commit_record(repository, adp_record('active'), '2025-01-08')
        history = BoundedHistory(repository / '.git', bound, bound=bound)

        signals, summary = collect_first_signals(history, date(2025, 1, 31).toordinal())

        self.assertEqual(signals['CVE-2025-0001']['active']['day'], date(2025, 1, 8).toordinal())
        self.assertEqual(signals['CVE-2025-0001']['poc_or_active']['day'], date(2025, 1, 3).toordinal())
        self.assertEqual(summary['commits_read'], 3)

    def test_after_bound_commit_is_refused_by_adp_reader(self):
        repository = self.root / 'git'
        bound = commit_record(repository, adp_record('none'), '2025-01-01')
        later = commit_record(repository, adp_record('active'), '2025-01-03')

        with self.assertRaisesRegex(ValueError, 'outside the allowed bound'):
            BoundedHistory(repository / '.git', later, bound=bound)

    def test_non_cisa_adp_cannot_create_exploitation_signal(self):
        values = exploitation_values(adp_record('active', provider='another-provider'))

        self.assertEqual(values, set())

    def test_cutoff_excludes_later_active_transition(self):
        repository = self.root / 'git'
        commit_record(repository, adp_record('poc'), '2025-01-01')
        bound = commit_record(repository, adp_record('active'), '2025-01-03')
        history = BoundedHistory(repository / '.git', bound, bound=bound)

        signals, summary = collect_first_signals(history, date(2025, 1, 2).toordinal())

        self.assertNotIn('active', signals['CVE-2025-0001'])
        self.assertIn('poc_or_active', signals['CVE-2025-0001'])

    def test_schema6_preserves_parent_and_rejects_modified_labels(self):
        parent = schema5_release(self.root)
        legacy = read_labels(parent)
        with np.load(parent / 'catalog.npz', allow_pickle=False) as catalog:
            identifiers = catalog['identifiers']
        sources = {}
        for name in (*SOURCES, 'adp_poc_or_active'):
            sources[name] = {}
        labels = extend_labels(identifiers, legacy, np.zeros(len(identifiers)), sources, 738889)
        destination = self.root / 'extended'

        inherited = build_release(parent, destination, labels, {})
        manifest, digest = verify_release(destination)
        reader = SignalReader(destination, digest)

        self.assertEqual(manifest['schema_version'], 6)
        self.assertFalse(hasattr(reader.view(738886), 'extended_evidence_all'))
        for name, checksum in inherited.items():
            self.assertEqual(sha256_file(destination / name), checksum)
        with (destination / 'labels.npz').open('ab') as handle:
            handle.write(b'modified')
        with self.assertRaisesRegex(ValueError, 'digest mismatch: labels.npz'):
            SignalReader(destination, digest)
