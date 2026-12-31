from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from experiments.review_figures_plots import plot_lag


class ReviewFiguresPlotsTests(unittest.TestCase):
    def test_lag_ticks_stop_at_the_last_named_interval(self):
        intervals = (0, 1, 3, 10, 30, 100, 300)
        with TemporaryDirectory() as temporary:
            for longest, ticks in ((797, intervals), (300, intervals), (35, intervals[:5])):
                with self.subTest(longest=longest):
                    rows = [SimpleNamespace(cna_adp_days=0, nvd_days=1, kev_days=longest)]
                    axes = plot_lag(Path(temporary) / 'lag.pdf', rows)
                    self.assertEqual(axes.get_xscale(), 'symlog')
                    self.assertEqual(axes.get_xlim(), (0, longest))
                    self.assertEqual(tuple(axes.get_xticks()), ticks)
                    self.assertEqual(axes.xaxis.get_transform().linthresh, 1)
