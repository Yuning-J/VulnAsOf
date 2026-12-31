from datetime import date
import unittest

from experiments.product_lag import LagOffsets, iter_lag_offsets, naming_history

NAMED = [{'affected': {'vendor': 'acme', 'product': 'widget', 'defaultStatus': 'affected'}}]
PREREQUISITE = [{'children': [], 'matches': [{'product': ['o', 'acme', 'platform'], 'vulnerable': False}]}]
VULNERABLE = [{'children': [], 'matches': [{'product': ['a', 'acme', 'widget'], 'vulnerable': True}]}]


class NamingHistoryTests(unittest.TestCase):
    def test_product_named_on_publication_day_has_zero_lag(self):
        points = [(10, NAMED)]

        history = naming_history(points, True, 10)

        self.assertEqual(history, ('named', 10, False))

    def test_first_named_day_follows_known_absence(self):
        points = [(10, []), (18, NAMED)]

        history = naming_history(points, True, 10)

        self.assertEqual(history, ('absent', 18, False))

    def test_unknown_stretch_before_naming_censors_the_first_day(self):
        points = [(10, []), (12, None), (18, NAMED)]

        history = naming_history(points, True, 10)

        self.assertEqual(history, ('absent', None, True))

    def test_unknown_publication_state_is_reported(self):
        points = [(10, None), (18, NAMED)]

        history = naming_history(points, True, 10)

        self.assertEqual(history, ('unknown', 18, False))

    def test_source_that_never_names_a_product_is_not_censored(self):
        points = [(10, []), (30, [])]

        history = naming_history(points, True, 10)

        self.assertEqual(history, ('absent', None, False))


class LagOffsetsTests(unittest.TestCase):
    def test_cutoff_and_prerequisites_do_not_create_events(self):
        day = date(2024, 1, 1).toordinal()
        histories = {
            0: {'cna': [(day, NAMED)], 'nvd': [(day, PREREQUISITE), (day + 6, VULNERABLE)]},
            1: {'cna': [(day, []), (day + 11, NAMED)], 'nvd': [(day, []), (day + 11, VULNERABLE)]},
        }
        rows = list(iter_lag_offsets({0: 2024, 1: 2024}, histories, ['first', 'second'], [day, day],
                                     [day + 3, day + 4], day + 10))

        self.assertEqual(rows, [
            LagOffsets('first', '2024-01-01', 2024, 10, 0, 'observed', 6, 'observed', 3),
            LagOffsets('second', '2024-01-01', 2024, 10, None, 'right_censored', None, 'right_censored', 4),
        ])

    def test_cohort_exclusions_and_cna_unknown_interval(self):
        day = date(2025, 1, 1).toordinal()
        known = {'cna': [(day, [])], 'nvd': [(day, VULNERABLE)]}
        histories = {
            0: known,
            1: {'cna': [(day, None)], 'nvd': [(day, VULNERABLE)]},
            2: {'cna': [(day, NAMED)], 'nvd': [(day, []), (day + 1, None), (day + 2, VULNERABLE)]},
            3: {'cna': [(day, []), (day + 1, None), (day + 2, NAMED)], 'nvd': [(day, VULNERABLE)]},
            4: known,
        }
        cohort = dict.fromkeys(range(5), 2025)
        rows = list(iter_lag_offsets(cohort, histories, ['same-day', 'unknown', 'nvd-gap', 'cna-gap', 'late'],
                                     [day] * 5, [day, day + 2, day + 2, day + 2, day + 6], day + 5))

        self.assertEqual(rows, [LagOffsets('cna-gap', '2025-01-01', 2025, 5, None, 'unknown_gap', 0, 'observed', 2)])


if __name__ == '__main__':
    unittest.main()
