import unittest

from experiments.revision_admission_totals import count_admissions


class CountAdmissionsTest(unittest.TestCase):
    def test_count_admissions_counts_cohort_columns_once_per_inventory(self):
        rule_entries = {'a': {1: 10, 2: 11, 9: 12}, 'b': {1: 10}}
        model_entries = {'a': {2: 9, 3: 9}, 'b': {}}

        totals = count_admissions(rule_entries, model_entries, {1, 2, 3})

        self.assertEqual(totals, {'rules': 3, 'union': 4, 'model_only': 1})


if __name__ == '__main__':
    unittest.main()
