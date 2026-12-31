"""Unit tests for earliest dated exploitation evidence endpoint sensitivity."""
import unittest

from experiments.decision_chain_inputs import FIRST
from experiments.earliest_evidence_endpoint import ARMS, build_indicators, endpoint_ordinal


class EarliestEvidenceEndpointTests(unittest.TestCase):
    def test_endpoint_ordinal_takes_minimum_of_listing_and_evidence(self):
        ev = {'publication': FIRST, 'listing': FIRST + 10, 'repository': FIRST + 4, 'model': None}
        self.assertEqual(endpoint_ordinal(FIRST + 10, ev, 'kev_listing'), FIRST + 10)
        self.assertEqual(endpoint_ordinal(FIRST + 10, ev, 'structured'), FIRST + 4)
        self.assertEqual(endpoint_ordinal(FIRST + 10, ev, 'public_statement'), FIRST + 10)

        later = {'publication': FIRST, 'listing': FIRST + 5, 'repository': FIRST + 12, 'model': FIRST - 1}
        self.assertEqual(endpoint_ordinal(FIRST + 5, later, 'structured'), FIRST + 5)
        self.assertEqual(endpoint_ordinal(FIRST + 5, later, 'public_statement'), FIRST - 1)

    def test_build_indicators_handles_strict_cutoff_and_postpub_filter(self):
        records = {
            ('inv0', 'CVE-2024-0001'): {
                'publication': FIRST,
                'listing': FIRST + 10,
                **{arm: FIRST + 4 for arm in ARMS},
            },
            ('inv0', 'CVE-2024-0002'): {
                'publication': FIRST,
                'listing': FIRST + 10,
                **{arm: FIRST + 1 for arm in ARMS},
            },
        }
        evidence = {
            'CVE-2024-0001': {'publication': FIRST, 'listing': FIRST + 10, 'repository': FIRST + 4, 'model': None},
            'CVE-2024-0002': {'publication': FIRST, 'listing': FIRST + 10, 'repository': FIRST, 'model': None},
        }
        all_ind, all_scope = build_indicators(records, evidence, 'structured', post_pub_only=False)
        self.assertEqual(all_scope, {'pairs': 2, 'cves': 2, 'inventories': 1})
        # Selected on day +4, cutoff day +4 -> strictly before fails (0)
        self.assertEqual(all_ind['primary', 'inv0', ARMS[0]]['CVE-2024-0001'][2], 0)
        # Selected on day +1, cutoff day +0 -> strictly before fails (0)
        self.assertEqual(all_ind['primary', 'inv0', ARMS[0]]['CVE-2024-0002'][2], 0)

        post_ind, post_scope = build_indicators(records, evidence, 'structured', post_pub_only=True)
        self.assertEqual(post_scope, {'pairs': 1, 'cves': 1, 'inventories': 1})
        self.assertIn('CVE-2024-0001', post_ind['primary', 'inv0', ARMS[0]])
        self.assertNotIn('CVE-2024-0002', post_ind['primary', 'inv0', ARMS[0]])
