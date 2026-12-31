import gzip
import tempfile
import unittest
from pathlib import Path

import numpy as np

from experiments.reader_spot_check import read_epss_file


class ReadEpssFileTests(unittest.TestCase):
    def test_scores_are_read_as_float32_after_the_model_comment(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'epss_scores-2024-01-01.csv.gz'
            with gzip.open(path, 'wt') as epss_file:
                epss_file.write('#model_version:v2023.03.01,score_date:2024-01-01T00:00:00+0000\n')
                epss_file.write('cve,epss,percentile\nCVE-2024-0001,0.01167,0.83338\n')

            scores = read_epss_file(path)

        self.assertEqual(scores, {'CVE-2024-0001': np.float32(0.01167)})

    def test_file_without_a_model_comment_is_read_from_its_header(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'epss_scores-2021-04-14.csv.gz'
            with gzip.open(path, 'wt') as epss_file:
                epss_file.write('cve,epss,percentile\nCVE-2021-0001,0.5,0.9\n')

            scores = read_epss_file(path)

        self.assertEqual(scores, {'CVE-2021-0001': np.float32(0.5)})


if __name__ == '__main__':
    unittest.main()
