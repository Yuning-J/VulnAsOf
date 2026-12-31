from pathlib import Path
import tempfile
import unittest

import numpy as np

from vulnasof.engine.replay import simulate
from vulnasof.engine.run import make_run
from vulnasof.signals.reader import SignalReader
from vulnasof.signals.vulrg import VulrgSignals
from support.builders import raw_release
from support.vulrg_builders import populated_release


class VulrgReplayTests(unittest.TestCase):
    def test_future_evidence_changes_only_decisions_on_or_after_its_date(self):
        with tempfile.TemporaryDirectory() as temporary:
            release, digest = populated_release(temporary)
            reader = SignalReader(release, digest)
            first_day = reader.manifest['first_day']
            evidence = np.zeros(len(reader.listings), dtype=np.int32)
            evidence[2] = first_day + 1
            signals = VulrgSignals(release, len(reader.listings), evidence)
            run = make_run(len(reader.listings), 'VulRG-Z', 1, 'inflow', 'primary', -1)

            simulate(reader, [run], {}, 3, 9, extra_priorities=signals.priorities)

            self.assertEqual(run.remediation_days[2], first_day + 1)
            self.assertGreater(run.remediation_days[0], first_day + 1)

    def test_common_kev_prefix_precedes_vulrg_ranking(self):
        with tempfile.TemporaryDirectory() as temporary:
            release, digest = populated_release(temporary)
            reader = SignalReader(release, digest)
            first_day = reader.manifest['first_day']
            evidence = np.zeros(len(reader.listings), dtype=np.int32)
            evidence[2] = first_day + 1
            signals = VulrgSignals(release, len(reader.listings), evidence)
            run = make_run(len(reader.listings), 'VulRG-R', 1, 'inflow', 'primary', -1)

            simulate(reader, [run], {}, 3, 9, kev_first=True, extra_priorities=signals.priorities)

            self.assertEqual(run.remediation_days[1], first_day + 1)
            self.assertNotEqual(run.remediation_days[2], first_day + 1)

    def test_vector_availability_applies_dated_addition_and_backwards_reset(self):
        with tempfile.TemporaryDirectory() as temporary:
            release, digest = raw_release(temporary)
            reader = SignalReader(release, digest)
            first_day = reader.manifest['first_day']
            signals = VulrgSignals(release, 4, np.zeros(4, dtype=np.int32))

            signals.priorities(reader.view(first_day))
            early_count = signals.component_counts.copy()
            signals.priorities(reader.view(first_day + 2))
            late_count = signals.component_counts.copy()
            signals.priorities(reader.view(first_day))

            self.assertEqual(early_count[0], 2)
            self.assertEqual(late_count[0], 3)
            np.testing.assert_array_equal(signals.component_counts, early_count)

    def test_unknown_vector_tombstone_removes_component(self):
        with tempfile.TemporaryDirectory() as temporary:
            release, digest = raw_release(temporary)
            reader = SignalReader(release, digest)
            first_day = reader.manifest['first_day']
            with (release / 'cvss_vectors.jsonl').open('a') as handle:
                handle.write('[1,' + str(first_day + 2) + ',[]]\n')
            signals = VulrgSignals(release, 4, np.zeros(4, dtype=np.int32))

            signals.priorities(reader.view(first_day + 2))

            self.assertEqual(signals.component_counts[1], 2)

    def test_vulrg_component_availability_follows_daily_file_membership(self):
        with tempfile.TemporaryDirectory() as temporary:
            release, digest = raw_release(temporary, omit_epss_on_day_three=True)
            reader = SignalReader(release, digest)
            first_day = reader.manifest['first_day']
            signals = VulrgSignals(release, 4, np.zeros(4, dtype=np.int32))

            signals.priorities(reader.view(first_day + 1))
            self.assertEqual(signals.component_counts[0], 2)
            signals.priorities(reader.view(first_day + 2))
            self.assertEqual(signals.component_counts[0], 2)
            signals.priorities(reader.view(first_day + 3))

            self.assertEqual(signals.component_counts[0], 3)
