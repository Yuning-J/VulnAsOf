import unittest

from experiments.check_products import delay_summary, forward_configuration
from vulnasof.sources.product_history import parse_product_details
from support.product_builders import configuration, configuration_text
from support.text_builders import text_change


class ProductCheckTests(unittest.TestCase):
    def test_delay_median_accounts_for_right_censoring(self):
        summary = delay_summary([(0, True), (10, True), (5, False), (20, False)])
        self.assertEqual(summary[:3], [4, 2, 2])
        self.assertEqual(summary[-1], 10)
        self.assertEqual(summary[4], 5)

    def test_censored_majority_can_leave_the_median_unreached(self):
        summary = delay_summary([(3, True), (4, False), (4, False)])
        self.assertEqual(summary[-1], '')

    def test_forward_edit_reports_missing_old_roots(self):
        change = text_change(2, 'Changed', configuration_text(), configuration_text('two'), kind='CPE Configuration')
        detail = parse_product_details(change)[0]
        roots, failure = forward_configuration([], detail)
        self.assertEqual(failure, 'old root absent')
        self.assertEqual(roots, configuration('two'))
