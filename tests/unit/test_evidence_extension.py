import unittest

import numpy as np

from vulnasof.labels.extension import SOURCES, extend_labels


class EvidenceExtensionTests(unittest.TestCase):
    def setUp(self):
        self.identifiers = np.array(['CVE-2025-0001'])
        self.legacy = {'kev': np.array([120], dtype=np.int32), 'evidence_all': np.array([110], dtype=np.int32)}
        self.sources = {}
        for name in (*SOURCES, 'adp_poc_or_active'):
            self.sources[name] = {}
        self.rejections = np.zeros(1, dtype=np.int32)

    def test_three_source_dates_choose_earliest_and_keep_legacy(self):
        self.sources['inthewild']['CVE-2025-0001'] = 110
        self.sources['adp_active']['CVE-2025-0001'] = 105
        self.sources['msrc']['CVE-2025-0001'] = 100

        labels = extend_labels(self.identifiers, self.legacy, self.rejections, self.sources, 130)

        self.assertEqual(labels['extended_evidence_all'][0], 100)
        self.assertEqual(labels['extended_evidence_sources'][0], 'msrc')
        np.testing.assert_array_equal(labels['evidence_all'], self.legacy['evidence_all'])

    def test_tied_earliest_dates_retain_both_sources(self):
        self.sources['msrc']['CVE-2025-0001'] = 100
        self.sources['adp_active']['CVE-2025-0001'] = 100

        labels = extend_labels(self.identifiers, self.legacy, self.rejections, self.sources, 130)

        self.assertEqual(labels['extended_evidence_sources'][0], 'adp_active;msrc')

    def test_poc_alone_is_not_exploitation(self):
        self.sources['adp_poc_or_active']['CVE-2025-0001'] = 90

        labels = extend_labels(self.identifiers, self.legacy, self.rejections, self.sources, 130)

        self.assertEqual(labels['extended_non_kev'][0], 0)
        self.assertEqual(labels['extended_evidence_all'][0], 120)

    def test_after_cutoff_and_rejected_sources_are_not_labels(self):
        self.sources['msrc']['CVE-2025-0001'] = 131
        self.sources['adp_active']['CVE-2025-0001'] = 100
        self.rejections[0] = 125

        labels = extend_labels(self.identifiers, self.legacy, self.rejections, self.sources, 130)

        self.assertEqual(labels['msrc'][0], 0)
        self.assertEqual(labels['adp_active'][0], 0)

    def test_inferred_msrc_date_retains_its_rule(self):
        self.sources['msrc']['CVE-2025-0001'] = 100

        labels = extend_labels(self.identifiers, self.legacy, self.rejections, self.sources, 130,
                               msrc_rules={'CVE-2025-0001': 'inferred_initial'})

        self.assertEqual(labels['msrc'][0], 100)
        self.assertEqual(labels['msrc_dating_rule'][0], 'inferred_initial')

    def test_future_kev_does_not_enter_extended_evidence(self):
        self.legacy['kev'][0] = 150

        labels = extend_labels(self.identifiers, self.legacy, self.rejections, self.sources, 130)

        self.assertEqual(labels['kev'][0], 150)
        self.assertEqual(labels['extended_evidence_all'][0], 0)
