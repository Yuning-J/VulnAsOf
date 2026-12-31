from datetime import date
import json
from pathlib import Path
import tempfile
import unittest

import numpy as np

from vulnasof.signals.daily import build_daily
from support.builders import write_epss


class DailyTests(unittest.TestCase):
    def test_sequential_numpy_files_preserve_scores_lev_and_missing_days(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / 'epss'
            source.mkdir()
            identifiers = np.array(['CVE-2024-0001', 'CVE-2024-0002', 'CVE-2024-0003'])
            first_day = date(2024, 1, 1).toordinal()
            write_epss(source / 'epss_scores-2024-01-01.csv.gz', 'cve,epss', [('CVE-2024-0001', 0.3)])
            write_epss(source / 'epss_scores-2024-01-03.csv.gz', 'cve,epss', [('CVE-2024-0002', 0.6)])
            write_epss(source / 'epss_scores-2024-01-05.csv.gz', 'cve,epss', [('CVE-2024-0001', 0.6)])

            build_daily(root, source, identifiers, first_day, first_day + 4, [first_day + 1, first_day + 3])

            scores = np.load(root / 'epss.npy', allow_pickle=False)
            lev = np.load(root / 'lev.npy', allow_pickle=False)
            np.testing.assert_array_equal(scores, np.array([
                [0.3, -1, -1], [0.3, -1, -1], [-1, 0.6, -1], [-1, 0.6, -1], [0.6, -1, -1]],
                dtype=np.float32))
            np.testing.assert_allclose(lev, [
                [0.01, -1, -1], [0.02, -1, -1], [0.02, 0.02, -1],
                [0.02, 0.04, -1], [0.0396, 0.04, -1]])
            self.assertEqual(lev.dtype, np.float64)
            metadata = json.loads((root / 'epss_metadata.json').read_text())
            source_days = []
            for observation in metadata:
                source_days.append(observation['source_day'] - first_day)
            self.assertEqual(source_days, [0, 0, 2, 2, 4])
