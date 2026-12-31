from datetime import date
from pathlib import Path
import tempfile
import unittest

import numpy as np

from experiments.attacker_preferences import fit_years
from vulnasof.preferences.features import feature_names
from vulnasof.signals.files import sha256_file


class EvidencePreferenceTests(unittest.TestCase):
    def test_kev_and_extended_refits_use_different_labels_and_keep_empty_commit(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        destination = Path(temporary.name)
        (destination / 'release_manifest.json').write_text('{}\n')
        (destination / 'manifest.json').write_text('{}\n')
        publications, kev, evidence = [], [], []
        for year in range(2021, 2026):
            published = date(year, 6, 1).toordinal()
            publications.extend([published] * 3)
            kev.extend([published + 10, 0, 0])
            evidence.extend([published + 10, published + 20, 0])
        catalog = {'published': np.asarray(publications)}
        vectors = np.zeros((15, len(feature_names())))
        labels = {'kev': np.asarray(kev), 'extended_evidence_all': np.asarray(evidence)}
        manifest = {'first_day': date(2021, 4, 14).toordinal(), 'last_day': date(2026, 10, 26).toordinal()}
        digest = sha256_file(destination / 'release_manifest.json')

        kev_fit = fit_years(catalog, vectors, labels, manifest, 180, destination,
                            release_digest=digest, label_variant='kev')
        extended_fit = fit_years(catalog, vectors, labels, manifest, 180, destination,
                                 release_digest=digest, label_variant='extended')

        self.assertEqual(kev_fit['years'][-1]['current']['positives'], 1)
        self.assertEqual(extended_fit['years'][-1]['current']['positives'], 2)
        self.assertEqual(kev_fit['source_commit'], '')
        self.assertEqual(extended_fit['source_commit'], '')
        self.assertTrue((destination / 'prediction-kev.json').exists())
        self.assertTrue((destination / 'prediction-extended.json').exists())
