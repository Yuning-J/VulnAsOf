from pathlib import Path
import tempfile
import unittest

from experiments.compare_snapshot_outcomes import compare_tables
from vulnasof.signals.files import write_csv


def comparison_tables(directory, coverage, fixed_coverage, policy='EPSS'):
    directory.mkdir()
    write_csv(directory / 'outcomes.csv', ['policy', 'capacity', 'mode', 'population', 'label_set', 'cohort', 'coverage', 'mean_exposure'],
              [[policy, 0.15, 'inflow', 'primary', 'kev', 'pooled', coverage, 5]])
    write_csv(directory / 'fixed_followup.csv', ['policy', 'capacity', 'mode', 'population', 'cohort', 'followup_days', 'coverage', 'mean_exposure'],
              [[policy, 0.15, 'inflow', 'primary', 'pooled', 60, fixed_coverage, 3]])
    write_csv(directory / 'paired_contrasts.csv', ['first', 'second', 'metric', 'capacity', 'cohort', 'bootstrap_unit'], [])


class SnapshotComparisonTests(unittest.TestCase):
    def test_each_correction_is_isolated_and_largest_change_uses_percentage_points(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            comparison_tables(root / 'old', 0.4, 0.5)
            comparison_tables(root / 'window', 0.45, 0.48)
            comparison_tables(root / 'restored', 0.46, 0.58)

            largest = compare_tables(root / 'old', root / 'window', root / 'restored', root / 'comparison')

            self.assertAlmostEqual(largest['window']['percentage_points'], 5)
            self.assertAlmostEqual(largest['restoration']['percentage_points'], 10)
            self.assertEqual(largest['restoration']['followup'], 'fixed60')

    def test_missing_policy_keys_fail_instead_of_silently_shrinking_the_comparison(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            comparison_tables(root / 'old', 0.4, 0.5)
            comparison_tables(root / 'window', 0.4, 0.5)
            comparison_tables(root / 'restored', 0.4, 0.5, policy='FIFO')

            with self.assertRaisesRegex(ValueError, 'table keys differ'):
                compare_tables(root / 'old', root / 'window', root / 'restored', root / 'comparison')
