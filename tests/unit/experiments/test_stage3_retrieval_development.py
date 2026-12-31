import unittest

from experiments.stage3_retrieval_development import miss_reason
from vulnasof.matching.recovery_types import RecoveryFacts


class RetrievalMissTests(unittest.TestCase):
    def test_rank_and_dated_evidence_determine_miss_reason(self):
        available = {('a', 'vendor', 'app')}
        cases = (
            ('no_dated_dictionary_target', set(), None, (('vendor', 'app'),), 'Vendor app'),
            ('within_ranked_pool_below_20', available, 25, (('vendor', 'app'),), 'Vendor app'),
            ('outside_pool_vendor_and_product', available, None, (('vendor', 'app'),), 'Vendor app'),
            ('outside_pool_vendor_only', available, None, (('vendor', 'other'),), 'something'),
            ('outside_pool_product_only', available, None, (('other', 'app'),), ''),
            ('outside_pool_description_only', available, None, (), 'The app is affected'),
            ('outside_pool_no_text', available, None, (), ''),
            ('outside_pool_no_literal_mention', available, None, (), 'Something else'),
        )
        for expected, targets, rank, names, description in cases:
            with self.subTest(expected=expected):
                facts = RecoveryFacts(frozenset(), names, description)

                reason = miss_reason(targets, rank, facts)

                self.assertEqual(reason, expected)
