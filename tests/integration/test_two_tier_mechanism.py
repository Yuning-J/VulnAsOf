"""Exercise the carry-over and age-free options through inventory replay."""
from dataclasses import replace
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import numpy as np

from experiments.decision_chain_inputs import FIRST
from experiments.decision_chain_replay import TWO_TIER_NO_AGE, replay
from support.decision_chain_builders import LAST, fixture_run, release_fixture


def record_day(audits, run, day, offered, queue, selected):
    audits[run.arm.carry_over].append((day - FIRST, offered, len(queue), len(selected)))


class TwoTierMechanismTests(unittest.TestCase):
    def test_unused_tickets_carry_from_empty_and_partially_spent_days_into_a_later_backlog(self):
        with TemporaryDirectory() as temporary:
            reader = release_fixture(Path(temporary), dated_cvss=(90, 80, 100, 95))
            entries = {0: FIRST + 1, 1: FIRST + 2, 2: FIRST + 2, 3: FIRST + 2}
            expiry = fixture_run(reader, entries, range(4), policy='CVSS-any')
            carry = fixture_run(reader, entries, range(4), policy='CVSS-any')
            carry.arm = replace(carry.arm, carry_over=True)
            expiry.tickets[:] = carry.tickets[:] = [1, 2, 0, 0]
            audits = {False: [], True: []}

            replay(reader, [expiry, carry], FIRST, LAST, 3, 9.0, partial(record_day, audits))

            self.assertEqual(audits[False], [(0, 1, 0, 0), (1, 2, 1, 1), (2, 0, 3, 0), (3, 0, 3, 0)])
            self.assertEqual(audits[True], [(0, 1, 0, 0), (1, 3, 1, 1), (2, 2, 3, 2), (3, 0, 1, 0)])
            np.testing.assert_array_equal(expiry.remediation, [FIRST + 1, 0, 0, 0])
            np.testing.assert_array_equal(carry.remediation, [FIRST + 1, 0, FIRST + 2, FIRST + 2])

    def test_carry_over_keeps_a_ticket_when_the_only_admitted_column_is_rejected(self):
        with TemporaryDirectory() as temporary:
            reader = release_fixture(Path(temporary), rejected=[FIRST + 1, 0, 0, 0])
            carry = fixture_run(reader, {0: FIRST, 1: FIRST + 2}, range(4))
            carry.arm = replace(carry.arm, carry_over=True)
            carry.tickets[:] = [0, 1, 0, 0]

            replay(reader, [carry], FIRST, LAST, 3, 9.0)

            np.testing.assert_array_equal(carry.remediation, [0, FIRST + 2, 0, 0])

    def test_age_free_tier_promotes_older_critical_cve_and_keeps_the_dated_kev_prefix(self):
        with TemporaryDirectory() as temporary:
            reader = release_fixture(Path(temporary), publications=(-1, -1, 0, 0),
                                     listed=[0, FIRST, 0, FIRST], dated_cvss=(99, 100, 91, 80))
            one_listed = dict.fromkeys((0, 2, 3), FIRST)
            two_listed = dict.fromkeys(range(4), FIRST)
            standard = fixture_run(reader, one_listed, (2, 3))
            age_free = fixture_run(reader, one_listed, (2, 3), policy=TWO_TIER_NO_AGE)
            listed_only = fixture_run(reader, two_listed, (2, 3), policy=TWO_TIER_NO_AGE)
            standard.tickets[:] = age_free.tickets[:] = [0, 0, 0, 2]
            listed_only.tickets[:] = [0, 0, 0, 1]

            replay(reader, [standard, age_free, listed_only], FIRST, LAST, 3, 9.0)

            np.testing.assert_array_equal(standard.columns[standard.remediation == LAST], [2, 3])
            np.testing.assert_array_equal(age_free.columns[age_free.remediation == LAST], [0, 3])
            np.testing.assert_array_equal(listed_only.columns[listed_only.remediation == LAST], [3])
