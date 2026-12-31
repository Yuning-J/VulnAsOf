from pathlib import Path
import tempfile
import unittest

import numpy as np

from vulnasof.engine.replay import simulate
from vulnasof.engine.run import make_run
from vulnasof.signals.reader import SignalReader
from vulnasof.signals.window import ReplayWindow
from support.builders import raw_release


class ReplayWindowTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        release, digest = raw_release(Path(temporary.name))
        self.reader = SignalReader(release, digest)

    def test_window_preserves_shared_dated_signals_and_release_digest(self):
        first = self.reader.manifest['first_day'] + 2
        window = ReplayWindow(self.reader, first)

        view = window.view(first)
        shared = self.reader.view(first)

        self.assertEqual(window.digest, self.reader.digest)
        self.assertEqual(self.reader.manifest['first_day'], first - 2)
        np.testing.assert_array_equal(view.epss, shared.epss)
        np.testing.assert_array_equal(view.lev, shared.lev)
        np.testing.assert_array_equal(view.cvss, shared.cvss)

    def test_older_publications_and_known_kev_cannot_enter_window_backlog(self):
        day = self.reader.manifest['last_day']
        window = ReplayWindow(self.reader, day)
        runs = []
        for name in ('EPSS', 'CVSS-any', 'Two-tier', 'Random'):
            runs.append(make_run(4, name, 1.0, 'fixed', 'primary', 7))

        capacities = simulate(window, runs, {}, 3, 9.0, kev_first=True)

        np.testing.assert_array_equal(capacities['fixed', 1.0, 'primary'], [1])
        for run in runs:
            np.testing.assert_array_equal(run.remediation_days, [0, 0, 0, day])

    def test_window_start_outside_release_refuses(self):
        for day in (self.reader.manifest['first_day'] - 1, self.reader.manifest['last_day'] + 1):
            with self.subTest(day=day):
                with self.assertRaisesRegex(ValueError, 'outside the shared release'):
                    ReplayWindow(self.reader, day)

    def test_window_refuses_decisions_before_its_start(self):
        day = self.reader.manifest['last_day']
        window = ReplayWindow(self.reader, day)

        with self.assertRaisesRegex(ValueError, 'outside the replay window'):
            window.view(day - 1)
