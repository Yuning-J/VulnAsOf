"""Round-trip the saved indicators and strict pre-listing coverage."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import numpy as np

from experiments.decision_chain_inputs import FIRST
from experiments.decision_chain_robustness_measurements import (
    check_outcome_rows, read_indicators, reconstruct_coverage, write_measurements,
)
from support.decision_chain_builders import LAST, fixture_run, release_fixture


class CoverageTests(unittest.TestCase):
    def test_persisted_indicators_reconstruct_strict_prelisting_coverage(self):
        with TemporaryDirectory() as temporary:
            destination = Path(temporary)
            reader = release_fixture(destination, listed=np.array([FIRST + 1, FIRST + 2, FIRST, FIRST + 3]))
            run = fixture_run(reader, {}, (0, 1, 2))
            run.remediation[:] = [FIRST, FIRST + 2, 0]
            indicators_path = destination / 'indicators.csv.gz'
            outcomes_path = destination / 'outcomes.csv'

            write_measurements(indicators_path, outcomes_path, [run], reader,
                               {'fixture': ('primary', 'fixture')}, LAST, yearly=False)
            coverage = reconstruct_coverage(read_indicators(indicators_path))

            key = ('primary', 'fixture', run.arm.name, 'all')
            self.assertEqual(coverage, {key: (2, 1, 0.5), (*key[:-1], '2024'): (2, 1, 0.5)})
            self.assertEqual(check_outcome_rows(outcomes_path, coverage, {key}), 1)
