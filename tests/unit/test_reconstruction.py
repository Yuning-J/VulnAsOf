from collections import Counter
import unittest

from vulnasof.asof.reconstruction import reconstruct_cve
from support.builders import history_event, sample_vector


class ReconstructionTests(unittest.TestCase):
    def setUp(self):
        self.first_day = 738886
        self.high = (1, '3.1', sample_vector())
        self.low = (1, '3.1', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L')

    def test_added_score_is_absent_before_event_day(self):
        events = [history_event(2, 'Added', new=self.high)]

        points, _, _, _ = reconstruct_cve(self.first_day, Counter({self.high: 1}), events, self.first_day, self.first_day + 3, self.first_day)

        self.assertEqual(points, [(self.first_day, (-1, -1, -1, -1)), (self.first_day + 1, (-1, 98, -1, 98))])

    def test_changed_score_preserves_old_value_before_event(self):
        events = [history_event(2, 'Changed', old=self.low, new=self.high)]

        points, _, _, _ = reconstruct_cve(self.first_day, Counter({self.high: 1}), events, self.first_day, self.first_day + 3, self.first_day)

        self.assertEqual(points[0][1][1], 73)
        self.assertEqual(points[1][1][1], 98)

    def test_removed_score_is_present_before_removal(self):
        events = [history_event(2, 'Removed', old=self.high)]

        points, _, _, _ = reconstruct_cve(self.first_day, Counter(), events, self.first_day, self.first_day + 3, self.first_day)

        self.assertEqual(points, [(self.first_day, (-1, 98, -1, 98)), (self.first_day + 1, (-1, -1, -1, -1))])

    def test_undo_failure_hides_every_scorer_before_failure_day(self):
        events = [history_event(2, 'Added', new=self.low)]
        snapshot = Counter({self.high: 1, (0, '3.1', sample_vector()): 1})

        points, _, trust_day, _ = reconstruct_cve(self.first_day, snapshot, events, self.first_day, self.first_day + 3, self.first_day)

        self.assertEqual(points[0][1], (-1, -1, -1, -1))
        self.assertEqual(trust_day, self.first_day + 1)

    def test_missing_origin_assumes_residual_score_at_publication(self):
        points, _, _, has_origin = reconstruct_cve(self.first_day, Counter({self.high: 1}), [], self.first_day, self.first_day + 3, self.first_day)

        self.assertEqual(points, [(self.first_day, (-1, 98, -1, 98))])
        self.assertFalse(has_origin)

    def test_origin_residual_failure_hides_scores_until_snapshot(self):
        events = [{'created': '2024-01-01T00:00:00', 'event_name': 'New CVE Received', 'details': []}]

        points, _, trust_day, _ = reconstruct_cve(self.first_day, Counter({self.high: 1}), events, self.first_day, self.first_day + 3, self.first_day)

        self.assertEqual(trust_day, self.first_day + 3)
        self.assertEqual(points[0][1], (-1, -1, -1, -1))
