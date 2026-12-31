import unittest

from experiments.unknown_shares import is_unknown


class IsUnknownTests(unittest.TestCase):
    def test_null_state_on_the_day_is_unknown(self):
        self.assertTrue(is_unknown([(10, None), (20, [])], 15))

    def test_known_absence_is_not_unknown(self):
        self.assertFalse(is_unknown([(10, None), (20, [])], 20))

    def test_day_before_the_first_point_is_unknown(self):
        self.assertTrue(is_unknown([(10, [])], 9))


if __name__ == '__main__':
    unittest.main()
