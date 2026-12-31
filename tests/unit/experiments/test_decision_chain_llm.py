"""Publication-day model admissions and budgeted replay fixtures."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

import numpy as np

from experiments.decision_chain_inputs import FIRST
from experiments.decision_chain_llm import inventory_model_alerts, parse_model_selection, union_entries
from experiments.decision_chain_replay import Arm, build_run, replay
from support.decision_chain_builders import LAST, release_fixture


class DecisionChainLlmAdmissionTests(unittest.TestCase):
    def make_reader(self, rejections=None, pauses=()):
        if rejections is None:
            rejections = np.zeros(2, dtype=np.int32)
        return SimpleNamespace(
            catalog={'published': np.array([FIRST, FIRST + 1], dtype=np.int32)},
            rejection_pauses=pauses,
            rejections=rejections,
        )

    def test_model_selection_is_admitted_on_its_publication_day(self):
        reader = self.make_reader()
        product = ('a', 'vendor', 'widget')

        alerts = inventory_model_alerts(
            reader,
            {'CVE-2024-0001': {product}},
            {'CVE-2024-0001': 0},
            {product: ['fixture']},
            {'fixture': [product]},
        )

        self.assertEqual(alerts['fixture'], {0: FIRST})

    def test_rejected_model_selection_fails_the_replay_gate(self):
        reader = self.make_reader(np.array([FIRST, 0], dtype=np.int32))
        product = ('a', 'vendor', 'widget')

        alerts = inventory_model_alerts(
            reader,
            {'CVE-2024-0001': {product}},
            {'CVE-2024-0001': 0},
            {product: ['fixture']},
            {'fixture': [product]},
        )

        self.assertEqual(alerts['fixture'], {})

    def test_union_keeps_the_earlier_rule_or_model_day(self):
        rule_entries = {0: FIRST + 2}
        model_entries = {0: FIRST, 1: FIRST + 1}

        combined = union_entries(rule_entries, model_entries)

        self.assertEqual(combined, {0: FIRST, 1: FIRST + 1})

    def test_invalid_and_missing_replies_select_nothing(self):
        supplied_input = {
            'description': 'A known phrase in the source description.',
            'affected': [],
            'candidates': [{'id': 1, 'cpe_name': 'cpe:2.3:a:vendor:widget:*:*:*:*:*:*:*:*'}],
        }
        replies = (
            (None, 'missing'),
            ({'error': 'request failed'}, 'request_error'),
            ({'content': '{"answer":"selected"', 'finish_reason': 'length'}, 'truncated'),
            ({'content': '{not json', 'finish_reason': 'stop'}, 'invalid'),
        )
        for reply, expected_status in replies:
            with self.subTest(status=expected_status):
                products, status, _ = parse_model_selection(reply, supplied_input)
                self.assertEqual(products, set())
                self.assertEqual(status, expected_status)
        reader = self.make_reader()
        alerts = inventory_model_alerts(reader, {}, {}, {}, {'fixture': []})
        self.assertEqual(alerts['fixture'], {})

    def test_false_match_spends_a_truth_sized_ticket(self):
        with TemporaryDirectory() as temporary_directory:
            reader = release_fixture(Path(temporary_directory), publications=(0, 0, 0, 0))
            arm = Arm('primary', 'llm', 'EPSS', 'dated', 100)
            run = build_run('fixture', arm, {0: FIRST, 1: FIRST}, {0: None}, {0, 1},
                            reader.catalog['published'], FIRST, LAST)

            replay(reader, [run], FIRST, LAST, 3, 9.0)

        self.assertEqual(int(run.tickets.sum()), 1)
        self.assertEqual(int(run.remediation[1]), FIRST + 1)
        self.assertEqual(int(run.remediation[0]), 0)
        self.assertFalse(run.is_affected[1])


if __name__ == '__main__':
    unittest.main()
