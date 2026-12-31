import unittest

from experiments.stage3_paper_decomposition import CATEGORIES, RESIDUAL, paper_category
from tests.support.recovery_builders import recovery_example


class PaperDecompositionTests(unittest.TestCase):
    def test_saved_outcomes_include_invalid_reply_and_named_residual(self):
        target = ('a', 'acme', 'widget')
        wrong = ('a', 'acme', 'other')
        dictionary, _, _ = recovery_example([(target, 2)])
        scenarios = (
            (2, [1], 'valid', [target], CATEGORIES[0]),
            (1, [], 'valid', [], CATEGORIES[1]),
            (2, [], 'valid', [], CATEGORIES[2]),
            (2, [1], 'invalid', [], CATEGORIES[3]),
            (2, [1], 'truncated', [], CATEGORIES[3]),
            (2, [1], 'missing', [], CATEGORIES[3]),
            (2, [1], 'valid', [], CATEGORIES[4]),
            (2, [1], 'valid', [wrong], CATEGORIES[4]),
            (1, [1], 'valid', [], RESIDUAL),
        )

        for day, positions, status, selected, expected in scenarios:
            with self.subTest(day=day, positions=positions, status=status, selected=selected):
                row = {'day': day, 'true_candidate_positions': positions, 'reply_status': status,
                       'predictions': {'llm-select': selected}}

                category = paper_category(row, {target}, dictionary)

                self.assertEqual(category, expected)
