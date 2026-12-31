import unittest

from experiments.stage3_evaluate_retry import evaluate_case, retry_gate
from tests.support.recovery_builders import selection_example
from vulnasof.matching.recovery_types import RecoveryFacts
from vulnasof.matching.types import Matches

VALID_NONE = {'content': '{"answer":"none","selections":[]}', 'finish_reason': 'stop'}


def kit_input(description, supplied):
    return RecoveryFacts(frozenset(), (), description), {
        'cve_id': 'CVE-2023-0001', 'model_input': supplied, 'source_unknown': False,
    }


class RetryGateTests(unittest.TestCase):
    def test_complete_names_or_description_mentions_gate_valid_none(self):
        none = Matches(frozenset())
        complete = RecoveryFacts(frozenset(), (('Acme', 'Widget'),), '')
        mention = RecoveryFacts(frozenset(), (('n/a', 'unknown'),), 'Acme Widget before 1.2 has a flaw.')

        self.assertTrue(retry_gate(none, 'valid', complete))
        self.assertTrue(retry_gate(none, 'valid', mention))

    def test_missing_evidence_or_non_none_reply_keeps_case_outside_gate(self):
        none = Matches(frozenset())
        selected = Matches(frozenset({('a', 'acme', 'widget')}))
        incomplete = RecoveryFacts(frozenset(), (('Acme', 'n/a'),), 'A vulnerability was reported.')
        complete = RecoveryFacts(frozenset(), (('Acme', 'Widget'),), '')
        cases = ((none, 'valid', incomplete), (selected, 'valid', complete), (none, 'invalid', complete),
                 (none, 'truncated', complete), (none, 'missing', complete))

        for prediction, status, facts in cases:
            with self.subTest(status=status, facts=facts):
                self.assertFalse(retry_gate(prediction, status, facts))


class RetryEvaluationTests(unittest.TestCase):
    def test_gated_none_takes_strict_retry_selection(self):
        product, supplied, selected = selection_example()
        facts, first = kit_input('Vendor App before 1.2 has a flaw.', supplied)

        original, final, main_status, retry_status = evaluate_case(VALID_NONE, first, selected, first, facts)

        self.assertEqual((original.products, final.products, main_status, retry_status),
                         (frozenset(), {product}, 'valid', 'valid'))

    def test_gated_retry_rejects_unlisted_id_and_missing_reply(self):
        _, supplied, _ = selection_example()
        facts, first = kit_input('Vendor App before 1.2 has a flaw.', supplied)
        invalid = {'content': '{"answer":"selected","selections":[{"candidate_id":2,"evidence":"Vendor App"}]}'}

        for reply, expected in ((invalid, 'invalid'), (None, 'missing')):
            with self.subTest(expected=expected):
                _, final, _, retry_status = evaluate_case(VALID_NONE, first, reply, first, facts)

                self.assertEqual((final.products, final.unknown, retry_status), (frozenset(), True, expected))

    def test_valid_main_selection_is_preserved_outside_gate(self):
        product, supplied, selected = selection_example()
        facts, first = kit_input('Vendor App before 1.2 has a flaw.', supplied)

        original, final, main_status, retry_status = evaluate_case(selected, first, None, None, facts)

        self.assertEqual((original.products, final.products, main_status, retry_status),
                         ({product}, {product}, 'valid', None))

    def test_retry_input_for_ungated_case_is_rejected(self):
        _, supplied, selected = selection_example()
        facts, first = kit_input('Vendor App before 1.2 has a flaw.', supplied)

        with self.assertRaisesRegex(ValueError, 'fixed gate'):
            evaluate_case(selected, first, None, first, facts)
