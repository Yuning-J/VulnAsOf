from collections import Counter
import unittest

from experiments.decision_chain_dictionary_audit import add_reachability, dated
from experiments.stage3_cna_screen import screen_candidates
from tests.support.recovery_builders import recovery_example
from vulnasof.matching.llm_selection import model_input


class DictionaryAuditTests(unittest.TestCase):
    def test_dictionary_reachability_separates_day_zero_cpe_from_pre_listing_entry(self):
        target = ('a', 'acme', 'device')
        truth = {target}
        dictionary = {target: 5}
        day = 2
        counts = Counter()

        add_reachability(counts, truth, dated(truth, dictionary, day), truth, dictionary, 6)

        self.assertEqual((counts['no_product_in_day0_dictionary'],
                          counts['no_dictionary_but_day0_nvd_cpe'],
                          counts['no_product_in_dictionary_before_listing']), (1, 1, 0))


class CnaScreenTests(unittest.TestCase):
    def test_exact_screen_retains_original_hits_before_promoting_new_dated_names(self):
        promoted = ('a', 'acme', 'widget')
        retained = ('o', 'acme', 'widget')
        future = ('h', 'acme', 'widget')
        unrelated = ('a', 'other', 'widget')
        dictionary, facts, _ = recovery_example([(promoted, 1), (retained, 1), (future, 3), (unrelated, 1)],
                                                  [('Acme Inc.', 'Widget')])
        supplied = model_input(facts, [unrelated, retained])

        original, ranked, protected = screen_candidates(supplied, dictionary, 2)

        self.assertEqual((original, ranked, protected),
                         ([unrelated, retained], [retained, promoted, unrelated], {retained, promoted}))
