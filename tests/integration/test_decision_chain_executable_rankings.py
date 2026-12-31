"""Verify the fixed prefix and 60-day endpoint with the shared replay and indicator code."""
from dataclasses import replace
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from experiments.decision_chain_inputs import FIRST
from experiments.decision_chain_replay import replay
from experiments.decision_chain_robustness_measurements import read_indicators, write_measurements
from support.decision_chain_builders import LAST, fixture_run, release_fixture


def record_first_day(selections, run, day, _tickets, _queue, selected):
    if day == FIRST:
        selections[run.arm.name] = selected.tolist()


class ExecutableRankingsTests(unittest.TestCase):
    def test_dated_two_tier_prefix_is_ordered_independently_of_unlisted_policy_and_clock(self):
        with TemporaryDirectory() as temporary:
            reader = release_fixture(Path(temporary), listed=[FIRST, FIRST, 0, 0],
                                     dated_cvss=(95, 100, 99, 80), final_cvss=(100, 95, 80, 99))
            entries = dict.fromkeys(range(4), FIRST)
            runs = []
            for policy, clock in (('FIFO', 'dated'), ('CVSS-any', 'snapshot')):
                run = fixture_run(reader, entries, range(4), policy=policy, clock=clock)
                run.arm = replace(run.arm, listed_policy='Two-tier')
                run.tickets[:] = [3, 0, 0, 0]
                runs.append(run)
            selections = {}

            replay(reader, runs, FIRST, LAST, 3, 9.0, partial(record_first_day, selections))

            self.assertEqual(selections, {'either/FIFO/dated': [1, 0, 2], 'either/CVSS-any/snapshot': [1, 0, 3]})

    def test_60_day_indicator_window_keeps_day_one_and_sixty_and_excludes_other_listings(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            reader = release_fixture(directory, listed=[FIRST, FIRST + 1, FIRST + 60, FIRST + 61])
            run = fixture_run(reader, {}, range(4))
            run.remediation[:] = [0, FIRST, 0, FIRST]
            indicators_path = directory / 'indicators.csv.gz'
            families = {'fixture': ('primary', 'fixture')}
            identifiers = reader.catalog['identifiers']

            write_measurements(indicators_path, directory / 'outcomes.csv', [run], reader, families, FIRST + 61,
                               yearly=False, include_listing=True)
            indicators = read_indicators(indicators_path, maximum_listing_lag=60)

            self.assertEqual(indicators['primary', 'fixture', run.arm.name], {
                identifiers[1]: (FIRST, '2024', 1), identifiers[2]: (FIRST, '2024', 0),
            })
