"""Tiny CVRF documents exercise union, advisory filtering and patch dates."""
import unittest

from vulnasof.reevaluation.cohorts import microsoft_cohort


class CohortTests(unittest.TestCase):
    def test_cvrf_union_keeps_old_and_late_cves_and_first_patch_day(self):
        vulnerability = {'CVE': 'CVE-2024-1000', 'RevisionHistory': [{'Date': '2024-04-09T00:00:00'}],
                         'CVSSScoreSets': [{'BaseScore': 7.8}, {'BaseScore': 9.8}]}
        documents = {'2024-04': {'Vulnerability': [vulnerability, {'CVE': 'ADV240001'},
                                                   {'CVE': 'CVE-2020-1000', 'RevisionHistory': [{'Date': '2025-01-01'}]}]},
                     '2024-05': {'Vulnerability': [vulnerability]}}

        cohort = microsoft_cohort(documents)

        self.assertEqual(len(cohort), 2)
        self.assertEqual(cohort[1]['months'], ['2024-04', '2024-05'])
        self.assertEqual(cohort[1]['patch_day'], 738985)
        self.assertEqual(cohort[1]['msrc_document_score'], 9.8)
