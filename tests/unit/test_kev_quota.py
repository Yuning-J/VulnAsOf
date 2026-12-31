from itertools import product
import unittest
from unittest.mock import patch

import numpy as np

from experiments.evaluate_quota_walk_forward import choose_cap
from vulnasof.engine.kev_quota import QUOTAS, QuotaDay, prepare_quota_days
from vulnasof.policies.allocation import candidate_orders
from vulnasof.reference.quota_oracle import hindsight_schedule, optimistic_actions, relaxed_oracle, score
from vulnasof.signals.decision_view import DecisionView


class QuotaTests(unittest.TestCase):
    def test_january_choice_scores_only_previous_complete_windows(self):
        publications = np.array([10, 45, 41, 20])
        labels = np.array([50, 70, 90, 120])
        schedules = np.zeros((len(QUOTAS), 4), dtype=int)
        schedules[QUOTAS.index(40), 0] = 20
        schedules[QUOTAS.index(100), 1:] = [60, 42, 22]

        cap, hits, count = choose_cap(schedules, publications, labels, first_day=1, cutoff=100)

        self.assertEqual((cap, count), (40, 1))
        self.assertEqual(sum(hits), 1)

    def test_cap_applies_to_slots_after_kev_and_keeps_both_queue_orders(self):
        queues = QuotaDay(10, 4, np.array([5]), np.array([1, 2, 0]), np.array([4, 3, 1, 2, 0]))
        untouched = np.zeros(6, dtype=int)
        np.testing.assert_array_equal(queues.select(untouched, 50), [5, 1, 4, 3])
        np.testing.assert_array_equal(queues.select(untouched, 100), [5, 1, 2, 0])

    def test_shortlists_and_bound_against_exhaustive_quota_histories(self):
        publications = np.array([10, 10, 10, 10, 11, 11, 12, 13])
        labels = np.array([14, 13, 0, 11, 13, 0, 14, 14])

        class Reader:
            manifest = {'first_day': 10, 'last_day': 13}
            catalog = {'published': publications}

            def reset(self):
                pass

            def view(self, day):
                columns = np.flatnonzero(publications <= day)
                if day == 12:
                    columns = columns[columns != 3]
                scores = np.array([95, 99, 81, 70, 98, 90, 93, 89])[columns]
                epss = np.array([2, 6, 1, 4, 8, 7, 3, 5], dtype=float)[columns]
                epss = epss if day % 2 == 0 else 10 - epss
                return DecisionView(day, columns, columns, publications[columns], columns,
                                    np.repeat(scores[:, None], 4, axis=1), epss, epss, epss,
                                    (labels[columns] > 0) & (labels[columns] <= day), 'test')

        reader = Reader()
        with patch('vulnasof.engine.kev_quota.inflow_capacity', return_value=np.array([2, 1, 2, 2])):
            days, warmup, earliest, _ = prepare_quota_days(reader, 11, 0.15)
        best = 0
        for caps in product(QUOTAS, repeat=len(days)):
            schedule = warmup.copy()
            for queues, quota in zip(days, caps):
                view = reader.view(queues.day)
                fresh, cvss, epss = candidate_orders(view)
                two_tier = np.where(fresh, cvss + np.max(epss) + 1, epss)
                kev_order = np.flatnonzero(view.kev)
                fresh_order = np.flatnonzero(fresh & ~view.kev)
                epss_order = np.flatnonzero(~view.kev)
                full = QuotaDay(queues.day, queues.capacity,
                                view.columns[kev_order[np.argsort(-two_tier[kev_order])]],
                                view.columns[fresh_order[np.argsort(-cvss[fresh_order])]],
                                view.columns[epss_order[np.argsort(-epss[epss_order])]])
                selected = full.select(schedule, quota)
                np.testing.assert_array_equal(queues.select(schedule, quota), selected)
                self.assertTrue(np.all((earliest[selected] > 0) & (earliest[selected] <= queues.day)))
                schedule[selected] = queues.day
            best = max(best, score(schedule, labels))

        warmup_hits = score(warmup, labels)
        bound, _, _ = relaxed_oracle(optimistic_actions(days, earliest, labels))
        witness, _ = hindsight_schedule(days, warmup, labels, 100)
        self.assertLessEqual(score(witness, labels), best)
        self.assertLessEqual(best, bound + warmup_hits)


if __name__ == '__main__':
    unittest.main()
