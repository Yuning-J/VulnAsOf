import json
from pathlib import Path
import tempfile
import unittest

from experiments.compare_signals import canonical_points, compare_fact_files


class SignalComparisonTests(unittest.TestCase):
    def test_common_window_uses_the_last_earlier_state_and_last_same_day_point(self):
        points = [(1, 'a'), (2, 'b'), (4, 'c'), (4, 'd'), (6, 'future')]

        canonical = canonical_points(points, 3, 5)

        self.assertEqual(canonical, [(3, 'b'), (4, 'd')])

    def test_unknown_tombstone_is_a_real_state_in_the_signal_comparison(self):
        points = [(1, 'text'), (2, None), (3, 'text')]

        canonical = canonical_points(points, 1, 3)

        self.assertEqual(canonical, points)

    def test_a_fact_present_only_in_the_old_release_is_reported_as_a_difference(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old = root / 'old.jsonl'
            new = root / 'new.jsonl'
            old.write_text(json.dumps([1, 3, {'exploitation': 'active'}]) + '\n')
            new.write_text('')

            mismatches = compare_fact_files(old, new, [1], 1, 5)

            self.assertEqual(mismatches, [0])
