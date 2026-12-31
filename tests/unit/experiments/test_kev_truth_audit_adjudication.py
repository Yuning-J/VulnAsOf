import unittest

from experiments.kev_truth_audit_adjudication import combine


def sheet(*verdicts):
    rows = {}
    for index, verdict in enumerate(verdicts):
        rows[f'u{index}'] = {'unit_id': f'u{index}', 'affected': verdict}
    return rows


class CombineTests(unittest.TestCase):
    def test_agreements_keep_shared_verdict_and_disagreements_take_the_decision(self):
        first = sheet('yes', 'no', 'unclear')
        second = sheet('yes', 'no', 'no')
        decisions = {'u2': {'unit_id': 'u2', 'affected': 'yes', 'basis': 'vendor advisory'}}

        verdicts = combine(first, second, decisions)

        self.assertEqual(verdicts, [('u0', 'yes', 'agreement'), ('u1', 'no', 'agreement'),
                                    ('u2', 'yes', 'adjudication')])

    def test_missing_decision_for_a_disagreement_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'No decision for disagreement u1'):
            combine(sheet('yes', 'yes'), sheet('yes', 'no'), {})

    def test_decision_for_an_agreed_unit_is_refused(self):
        decisions = {'u0': {'unit_id': 'u0', 'affected': 'no', 'basis': ''}}

        with self.assertRaisesRegex(ValueError, 'agreed unit u0'):
            combine(sheet('yes'), sheet('yes'), decisions)

    def test_invalid_decision_is_refused(self):
        decisions = {'u0': {'unit_id': 'u0', 'affected': 'maybe', 'basis': ''}}

        with self.assertRaisesRegex(ValueError, 'Invalid decision'):
            combine(sheet('yes'), sheet('no'), decisions)


if __name__ == '__main__':
    unittest.main()
