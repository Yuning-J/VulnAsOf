import unittest

from experiments.stage3_compare_repeat import compare
from tests.support.recovery_builders import selection_example


class RepeatComparisonTests(unittest.TestCase):
    def test_repeat_selection_increases_coverage_on_same_input(self):
        product, supplied, selected = selection_example()
        abstention = {'content': '{"answer":"none","selections":[]}', 'finish_reason': 'stop'}
        inputs = {'a': {'model_input': supplied, 'source_unknown': False}}

        comparison = compare(inputs, {'a': abstention}, {'a': selected}, {'a': {product}})

        self.assertEqual(comparison['agreement']['both_valid'], 1)
        self.assertEqual(comparison['agreement']['identical_parsed_products'], 0)
        self.assertEqual(comparison['repeat_minus_main']['matchable_share'], 1)
