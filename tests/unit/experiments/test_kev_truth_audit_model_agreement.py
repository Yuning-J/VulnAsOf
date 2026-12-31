import unittest

from experiments import kev_truth_audit_model_agreement


def row(unit_id, affected):
    return {'unit_id': unit_id, 'cve': 'CVE-2026-0001', 'part': 'a', 'vendor': 'vendor', 'product': unit_id,
            'affected': affected, 'evidence_url': 'https://vendor.test', 'affected_versions': '1.0', 'notes': ''}


class CompareTests(unittest.TestCase):
    def test_compare_skips_units_blank_in_either_sheet_and_lists_disagreements(self):
        # Arrange
        first = {'u1': row('u1', 'yes'), 'u2': row('u2', 'yes'), 'u3': row('u3', '')}
        second = {'u1': row('u1', 'yes'), 'u2': row('u2', 'no'), 'u3': row('u3', 'yes')}

        # Act
        pairs, disagreements, pending = kev_truth_audit_model_agreement.compare(first, second)

        # Assert
        self.assertEqual(pairs, {'u1': ('yes', 'yes'), 'u2': ('yes', 'no')})
        self.assertEqual(len(disagreements), 1)
        self.assertEqual(disagreements[0][0], 'u2')
        self.assertEqual(pending, 1)

    def test_compare_with_different_units_raises(self):
        # Act / Assert
        with self.assertRaisesRegex(ValueError, 'different units'):
            kev_truth_audit_model_agreement.compare({'u1': row('u1', 'yes')}, {'u2': row('u2', 'yes')})

    def test_confusion_counts_each_verdict_pair(self):
        # Act
        table = kev_truth_audit_model_agreement.confusion({'u1': ('yes', 'no'), 'u2': ('yes', 'no')})

        # Assert
        self.assertEqual(table['yes']['no'], 2)
        self.assertEqual(table['no']['yes'], 0)


if __name__ == '__main__':
    unittest.main()
