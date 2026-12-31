"""Behavioral checks for temporal matching, uncertainty and precision."""
from collections import Counter
from datetime import date
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from experiments.check_products import delay_summary
from experiments.stage2_matching import choose_threshold, make_methods, run_measures
from vulnasof.matching.cna_exact import CnaExact
from vulnasof.matching.cna_normalised import CnaNormalised
from vulnasof.matching.dictionary import ProductDictionary
from vulnasof.matching.either import Either
from vulnasof.matching.measures import count_prediction, first_matches
from vulnasof.matching.names import levenshtein, normalize
from vulnasof.matching.nvd_cpe import NvdCpe
from vulnasof.matching.records import affected_names, facts_on, vulnerable_products
from vulnasof.matching.types import Facts, Matches
from support.matching_builders import matching_record
from support.product_builders import configuration


class MatchingTests(unittest.TestCase):
    def setUp(self):
        self.product = ('a', 'microsoft', 'widget')
        self.dictionary = ProductDictionary([(self.product, 1)])

    def test_configuration_visible_on_day_ten_not_nine(self):
        record = matching_record()
        method = NvdCpe()
        self.assertEqual(method.match(facts_on(record, 9), 9).products, frozenset())
        self.assertEqual(method.match(facts_on(record, 10), 10).products, frozenset({self.product}))

    def test_future_dictionary_entry_unavailable_to_both_cna_methods(self):
        dictionary = ProductDictionary([(self.product, 10)])
        facts = Facts(frozenset(), (('microsoft', 'widget'),))
        for method in (CnaExact(dictionary), CnaNormalised(dictionary, .9)):
            self.assertFalse(method.match(facts, 9).products)
            self.assertEqual(method.match(facts, 10).products, frozenset({self.product}))

    def test_legal_suffix_and_common_vendor_alias(self):
        self.assertEqual(normalize('Microsoft Corporation', True), 'microsoft')
        self.assertEqual(normalize('International Business Machines Corp.', True), 'ibm')
        prediction = CnaNormalised(self.dictionary, .9).match(facts_on(matching_record(), 1), 1)
        self.assertEqual(prediction.products, frozenset({self.product}))

    def test_similarity_above_and_below_threshold(self):
        facts = Facts(frozenset(), (('microsoft', 'widgit'),))
        self.assertEqual(CnaNormalised(self.dictionary, .8).match(facts, 1).products, frozenset({self.product}))
        self.assertFalse(CnaNormalised(self.dictionary, .9).match(facts, 1).products)

    def test_precision_penalizes_extra_product(self):
        counts = Counter()
        count_prediction(counts, Matches(frozenset({self.product, ('o', 'microsoft', 'widget')})), frozenset({self.product}))
        self.assertEqual(counts['matched'], 1)
        self.assertEqual(counts['true_positive_products'] / counts['predicted_products'], .5)

    def test_unknown_separate_from_known_no_match(self):
        counts = Counter()
        count_prediction(counts, Matches(frozenset(), True), frozenset({self.product}))
        count_prediction(counts, Matches(frozenset()), frozenset({self.product}))
        self.assertEqual((counts['unknown'], counts['known_no_match'], counts['eligible']), (1, 1, 2))

    def test_union_retains_known_hit_with_incomplete_other_source(self):
        method = Either(NvdCpe(), CnaNormalised(self.dictionary, .9))
        prediction = method.match(Facts(frozenset({self.product}), None), 1)
        counts = Counter()
        count_prediction(counts, prediction, frozenset({self.product}))
        self.assertEqual((counts['matched'], counts['unknown'], counts['source_unknown']), (1, 0, 1))

    def test_exact_is_lowercase_only(self):
        method = CnaExact(self.dictionary)
        self.assertEqual(method.match(Facts(None, (('MICROSOFT', 'WIDGET'),)), 1).products, frozenset({self.product}))
        self.assertFalse(method.match(Facts(None, (('Microsoft Corporation', 'Widget'),)), 1).products)

    def test_future_better_candidate_does_not_suppress_current_match(self):
        old = ('a', 'microsoft', 'widgit')
        dictionary = ProductDictionary([(old, 1), (self.product, 10)])
        method = CnaNormalised(dictionary, .8)
        facts = Facts(None, (('microsoft', 'widget'),))
        self.assertEqual(method.match(facts, 9).products, frozenset({old}))
        self.assertEqual(method.match(facts, 10).products, frozenset({self.product}))

    def test_first_match_detects_dictionary_creation_without_source_change(self):
        record = matching_record()
        dictionary = ProductDictionary([(self.product, 7)])
        first, uncertain = first_matches(record, make_methods(dictionary, .9), dictionary, 20)
        self.assertEqual(first, {'nvd-cpe': 10, 'cna-normalised': 7, 'either': 7})

    def test_first_match_respects_rejection_pause_and_resumption(self):
        record = matching_record(pauses=[(1, 12)])
        first, uncertain = first_matches(record, [NvdCpe()], self.dictionary, 20)
        self.assertEqual(first['nvd-cpe'], 12)

    def test_before_publication_has_known_empty_facts(self):
        self.assertEqual(facts_on(matching_record(), 0), Facts(frozenset(), ()))

    def test_vulnerable_only_excludes_configuration_prerequisites(self):
        roots = configuration()
        roots[0]['matches'][0]['vulnerable'] = False
        self.assertFalse(vulnerable_products(roots))

    def test_affected_status_filters_unaffected_names(self):
        entries = [{'affected': {'vendor': 'Microsoft', 'product': 'widget', 'versions': [{'status': 'unaffected'}]}}]
        self.assertEqual(affected_names(entries), ())
        entries[0]['affected']['defaultStatus'] = 'affected'
        self.assertEqual(affected_names(entries), (('Microsoft', 'widget'),))

    def test_levenshtein_counts_insert_delete_substitute_and_empty(self):
        self.assertEqual(levenshtein('kitten', 'sitting'), 3)
        self.assertEqual(levenshtein('', 'abc'), 3)
        self.assertEqual(levenshtein('abc', ''), 3)
        self.assertEqual(levenshtein('abcd', 'abcd'), 0)

    def test_km_median_includes_censoring(self):
        summary = delay_summary([(1, True), (2, False), (10, True), (10, False)])
        self.assertEqual(summary[6], 10)
        self.assertEqual(summary[2], 2)

    def test_final_truth_is_distinct_from_cutoff_configuration(self):
        record = matching_record()
        record.final_products = frozenset({('a', 'microsoft', 'replacement')})

        first, uncertain = first_matches(record, [NvdCpe()], self.dictionary, 20)

        self.assertEqual(first, {})

    def test_threshold_selection_excludes_2023_publications(self):
        earlier = date(2022, 1, 1).toordinal()
        heldout = date(2023, 1, 1).toordinal()
        cutoff = date(2024, 1, 1).toordinal()
        with TemporaryDirectory() as directory:
            destination = Path(directory)
            records = destination / 'records.jsonl'
            lines = []
            for column, published in enumerate((earlier, heldout)):
                lines.append(json.dumps([column, f'CVE-{date.fromordinal(published).year}-0001', published,
                    [[published, [self.product]]], [[published, [['microsoft', 'widget']]]], 0, [], 0, 0]))
            records.write_text('\n'.join(lines) + '\n')

            choose_threshold(records, self.dictionary, cutoff, destination)
            choice = json.loads((destination / 'threshold.json').read_text())

            self.assertEqual(choice['sample'], ['CVE-2022-0001'])

    def test_no_truth_excluded_and_counted_in_experiment(self):
        published = date(2024, 1, 1).toordinal()
        with TemporaryDirectory() as directory:
            destination = Path(directory)
            records = destination / 'records.jsonl'
            records.write_text(json.dumps([0, 'CVE-2024-0001', published, [[published, []]], [[published, []]], 0, [], published, 0]) + '\n')
            run_measures(records, self.dictionary, .9, {}, published + 10, destination)
            counts = json.loads((destination / 'exclusions.json').read_text())['2024']
            self.assertEqual(counts['no_final_vulnerable_cpe'], 1)
            self.assertNotIn('included', counts)
            self.assertEqual(len((destination / 'coverage.csv').read_text().splitlines()), 1)
