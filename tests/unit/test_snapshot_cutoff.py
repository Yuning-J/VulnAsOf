from collections import Counter
import unittest

from vulnasof.asof.reconstruction import reconstruct_cve
from support.builders import history_event, sample_vector


class SnapshotCutoffTests(unittest.TestCase):
    def test_change_after_window_end_is_undone_from_the_later_snapshot(self):
        high = (1, '3.1', sample_vector())
        low = (1, '3.1', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L')
        event = history_event(4, 'Changed', old=low, new=high)

        points, _, _, _ = reconstruct_cve(738886, Counter({high: 1}), [event], 738886, 738888, 738886, 738889)

        self.assertEqual(points, [(738886, (-1, 73, -1, 73))])
