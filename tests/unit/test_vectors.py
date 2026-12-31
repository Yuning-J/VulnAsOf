import unittest

from vulnasof.asof.vectors import base_score, history_vector
from support.builders import sample_vector


class VectorTests(unittest.TestCase):
    def test_display_name_overrides_source_for_all_vector_forms(self):
        cases = [('NIST ' + sample_vector(), 0), ('NIST: ' + sample_vector(), 0),
                 ('CISA-ADP ' + sample_vector(), 2), ('Vendor: ' + sample_vector(), 1),
                 ('NIST: (AV:N/AC:L/Au:N/C:P/I:P/A:P)', 0), ('(AV:N/AC:L/Au:N/C:P/I:P/A:P)', 2),
                 ('NIST (AV:N/AC:L/Au:N/C:P/I:P/A:P)', 0),
                 ('AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 2)]

        for value, expected in cases:
            with self.subTest(value=value):
                key = history_vector(value, 'CVSS V2' if 'Au:' in value else 'CVSS V3.1', '134c704f-9b21-4f2e-91b3-4a467353bcc0')

                self.assertEqual(key[0], expected)

    def test_bare_vector_uses_nist_event_source(self):
        key = history_vector(sample_vector(), 'CVSS V3.1', 'nvd@nist.gov')

        self.assertEqual(key[0], 0)

    def test_base_score_is_integer_tenths(self):
        score = base_score('3.1', sample_vector())

        self.assertEqual(score, 98)

    def test_unrecognized_history_value_is_rejected(self):
        with self.assertRaises(ValueError):
            history_vector('unexpected', 'CVSS V3.1', 'vendor')
