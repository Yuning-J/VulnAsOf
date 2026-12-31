from collections import Counter
import unittest

from experiments.stage3_paired_evaluation import contrast_row


class PairedContrastTests(unittest.TestCase):
    def test_paired_counts_and_coverage_reflect_discordances(self):
        patterns = Counter({(1, 1, 1, 1): 2, (0, 0, 1, 1): 1, (1, 2, 0, 0): 2, (0, 0, 0, 0): 1})

        row = contrast_row('all', 'all', patterns)

        self.assertEqual(row[2:7], [6, 2, 1, 2, 1])
        self.assertAlmostEqual(row[7], 1 / 6)
