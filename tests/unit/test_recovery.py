"""Time boundaries, rules, and candidate restriction of the recovery methods."""
import json
import unittest

from experiments.stage3_evaluate_replies import evaluate_replies
from support.matching_builders import matching_record
from support.recovery_builders import day, recovery_example
from vulnasof.matching.alias_learning import learn_observations
from vulnasof.matching.candidate_retrieval import CandidateRetriever
from vulnasof.matching.description_candidates import DescriptionCandidates, extract_mentions
from vulnasof.matching.learned_alias import LearnedAliases
from vulnasof.matching.llm_selection import model_input, parse_selection
from vulnasof.matching.recovery_types import AliasObservation, RecoveryFacts
from vulnasof.matching.recovery_rules import product_key
from vulnasof.matching.types import Matches


class RecoveryTests(unittest.TestCase):
    def test_repeated_vendor_prefix_recovers_product(self):
        triple = ('a', 'acme', 'widget')
        dictionary, facts, matcher = recovery_example([(triple, 1)], [('Acme', 'Acme Widget')], qualifiers=False, firmware=False)

        prediction = matcher.match(facts, day('2024-01-01'))

        self.assertEqual(prediction.products, {triple})

    def test_dotted_version_tail_recovers_product(self):
        triple = ('a', 'acme', 'widget')
        dictionary, facts, matcher = recovery_example([(triple, 1)], [('Acme', 'Widget 1.2.3')])

        prediction = matcher.match(facts, day('2024-01-01'))

        self.assertEqual(prediction.products, {triple})

    def test_explicit_version_tail_preserves_release_identity(self):
        self.assertEqual(product_key('Acme', 'Router 7100 version 1.2'), 'router7100')

    def test_series_and_firmware_qualifiers_recover_product(self):
        triple = ('o', 'acme', 'router7100_firmware')
        dictionary, facts, matcher = recovery_example([(triple, 1)], [('Acme', 'Router7100 Series Firmware')])

        prediction = matcher.match(facts, day('2024-01-01'))

        self.assertEqual(prediction.products, {triple})

    def test_device_prefers_available_firmware_over_hardware(self):
        hardware, firmware = ('h', 'acme', 'router'), ('o', 'acme', 'router_firmware')
        dictionary, facts, matcher = recovery_example([(hardware, 1), (firmware, 1)], [('Acme', 'Router')])

        prediction = matcher.match(facts, day('2024-01-01'))

        self.assertEqual(prediction.products, {firmware})

    def test_future_firmware_cannot_replace_available_hardware(self):
        hardware, firmware = ('h', 'acme', 'router'), ('o', 'acme', 'router_firmware')
        query_day = day('2024-01-01')
        dictionary, facts, matcher = recovery_example([(hardware, 1), (firmware, query_day + 1)], [('Acme', 'Router')])

        self.assertEqual(matcher.match(facts, query_day).products, {hardware})

    def test_placeholder_names_trigger_description_extraction(self):
        triple = ('a', 'acme', 'widget')
        dictionary, facts, matcher = recovery_example([(triple, 1)], [('n/a', 'unknown')], 'Acme Widget before 1.2 allows code execution.')

        prediction = DescriptionCandidates(matcher).match(facts, day('2024-01-01'))

        self.assertEqual(prediction.products, {triple})

    def test_known_empty_description_does_not_invent_products(self):
        dictionary, facts, matcher = recovery_example([], [('n/a', 'n/a')])

        prediction = DescriptionCandidates(matcher).match(facts, day('2024-01-01'))

        self.assertEqual((prediction.products, prediction.unknown), (frozenset(), False))

    def test_unknown_description_preserves_uncertainty(self):
        dictionary, facts, matcher = recovery_example([], (), None)

        prediction = DescriptionCandidates(matcher).match(facts, day('2024-01-01'))

        self.assertTrue(prediction.unknown)

    def test_description_extractor_keeps_bounded_product_mention(self):
        self.assertIn('Acme Widget', extract_mentions('A flaw in Acme Widget before 2.0 allows access.'))

    def test_alias_learner_uses_co_visible_state_and_never_final_truth(self):
        first_day, visible_day = day('2023-01-01'), day('2023-02-04')
        triple = ('a', 'real_vendor', 'real_product')
        record = matching_record([(first_day, frozenset()), (visible_day, frozenset({triple}))], [(first_day, (('Marketing', 'Brand'),))])
        record.published = first_day
        record.final_products = frozenset({('a', 'future', 'wrong')})

        observations = learn_observations([record])

        actual = []
        for point in observations:
            actual.append((point.day, point.products))
        self.assertEqual(actual, [(visible_day, frozenset({triple}))])

    def test_alias_pairs_visible_after_query_are_refused(self):
        triple = ('a', 'acme', 'widget')
        observation = AliasObservation(day('2024-02-02'), 'training', day('2023-01-01'), ('brand', 'name'), frozenset({triple}))
        aliases = LearnedAliases([observation], minimum_support=1)

        self.assertEqual(aliases.lookup(('brand', 'name'), day('2024-02-01')), frozenset())
        self.assertEqual(aliases.lookup(('brand', 'name'), day('2024-03-01')), {triple})

    def test_alias_on_month_boundary_waits_until_next_month(self):
        triple = ('a', 'acme', 'widget')
        observation = AliasObservation(day('2024-02-01'), 'training', 1, ('brand', 'name'), frozenset({triple}))
        aliases = LearnedAliases([observation], minimum_support=1)

        self.assertEqual(aliases.lookup(('brand', 'name'), day('2024-02-29')), frozenset())

    def test_evaluated_cve_cannot_supply_its_own_alias(self):
        triple = ('a', 'acme', 'widget')
        observation = AliasObservation(day('2024-01-01'), 'target', 1, ('brand', 'name'), frozenset({triple}))
        aliases = LearnedAliases([observation], minimum_support=1)

        self.assertEqual(aliases.lookup(('brand', 'name'), day('2024-03-01'), 'target'), frozenset())

    def test_alias_revision_withdraws_old_vote(self):
        triple = ('a', 'acme', 'widget')
        observations = [AliasObservation(day('2024-01-01'), 'training', 1, ('brand', 'name'), frozenset({triple})),
                        AliasObservation(day('2024-02-01'), 'training', 1, ('brand', 'name'), frozenset())]
        aliases = LearnedAliases(observations, minimum_support=1)

        self.assertEqual(aliases.lookup(('brand', 'name'), day('2024-03-01')), frozenset())

    def test_conflicting_alias_votes_below_consensus_are_refused(self):
        observations = [AliasObservation(day('2024-01-01'), 'first', 1, ('brand', 'name'), frozenset({('a', 'acme', 'widget')})),
                        AliasObservation(day('2024-01-01'), 'second', 1, ('brand', 'name'), frozenset({('a', 'other', 'widget')}))]
        aliases = LearnedAliases(observations, minimum_support=1, confidence=0.9)

        self.assertEqual(aliases.lookup(('brand', 'name'), day('2024-03-01')), frozenset())

    def test_valid_affected_names_keep_description_fallback_inactive(self):
        named, mentioned = ('a', 'acme', 'widget'), ('a', 'other', 'tool')
        dictionary, facts, matcher = recovery_example([(named, 1), (mentioned, 1)], [('Acme', 'Widget')], 'Other Tool before 2.0 is vulnerable.')

        prediction = DescriptionCandidates(matcher).match(facts, day('2024-01-01'))

        self.assertEqual(prediction.products, {named})

    def test_supported_alias_overrides_unreliable_literal_name_match(self):
        literal, learned = ('a', 'brand', 'name'), ('a', 'acme', 'widget')
        observation = AliasObservation(day('2024-01-01'), 'training', 1, ('brand', 'name'), frozenset({learned}))
        aliases = LearnedAliases([observation], minimum_support=1)
        dictionary, facts, matcher = recovery_example([(literal, 1), (learned, 1)], [('Brand', 'Name')], aliases=aliases)

        self.assertEqual(matcher.match(facts, day('2024-03-01')).products, {learned})

    def test_alias_inference_refuses_missing_self_exclusion_key(self):
        dictionary, facts, matcher = recovery_example([], [('Acme', 'Widget')], aliases=LearnedAliases([]))

        with self.assertRaisesRegex(ValueError, 'self-exclusion'):
            matcher.match_names(facts.affected, day('2024-03-01'))

    def test_repeated_training_cve_does_not_count_as_two_supporters(self):
        triple = ('a', 'acme', 'widget')
        observations = [AliasObservation(day('2024-01-01'), 'training', 1, ('brand', 'name'), frozenset({triple})),
                        AliasObservation(day('2024-01-02'), 'training', 1, ('brand', 'name'), frozenset({triple}))]
        aliases = LearnedAliases(observations, minimum_support=2)

        self.assertEqual(aliases.lookup(('brand', 'name'), day('2024-03-01')), frozenset())

    def test_candidate_retrieval_refuses_future_dictionary_entries(self):
        old, future = ('a', 'acme', 'widget_old'), ('a', 'acme', 'widget')
        query_day = day('2024-01-01')
        dictionary, facts, matcher = recovery_example([(old, 1), (future, query_day + 1)], [('Acme', 'Widget')])

        candidates = CandidateRetriever(dictionary, matcher).retrieve(facts, query_day)

        self.assertIn(old, candidates)
        self.assertNotIn(future, candidates)

    def test_transformed_collision_keeps_earliest_available_original(self):
        old, future = ('o', 'acme', 'router_firmware'), ('o', 'acme', 'router_series_firmware')
        query_day = day('2024-01-01')
        dictionary, facts, matcher = recovery_example([(old, 1), (future, query_day + 1)], [('Acme', 'Router')])

        self.assertEqual(matcher.match(facts, query_day).products, {old})

    def test_candidate_limit_is_twenty(self):
        entries = []
        for position in range(30):
            entries.append((('a', 'acme', 'widget_' + str(position)), 1))
        dictionary, facts, matcher = recovery_example(entries, [('Acme', 'Widget')])

        self.assertEqual(len(CandidateRetriever(dictionary, matcher).retrieve(facts, day('2024-01-01'))), 20)

    def test_future_entry_cannot_displace_old_entry_from_one_item_pool(self):
        old, future = ('a', 'acme', 'widget_old'), ('a', 'acme', 'widget')
        query_day = day('2024-01-01')
        dictionary, facts, matcher = recovery_example([(old, 1), (future, query_day + 1)], [('Acme', 'Widget')])
        retriever = CandidateRetriever(dictionary, matcher, limit=1, pool_size=1)

        self.assertEqual(retriever.retrieve(facts, query_day), [old])
        self.assertEqual(retriever.retrieve(facts, query_day + 1), [future])


class SelectionParserTests(unittest.TestCase):
    def setUp(self):
        self.triple = ('a', 'acme', 'widget')
        facts = RecoveryFacts(frozenset(), (('Acme', 'Widget'),), 'Acme Widget is vulnerable. See CVE-2024-12345.', 'CVE-2024-0001')
        self.supplied = model_input(facts, [self.triple])

    def test_model_fields_redact_target_and_referenced_identifiers(self):
        self.assertNotRegex(json.dumps(self.supplied), r'(?i)CVE[-_]\d')
        self.assertIn('identifier removed', self.supplied['description'])

    def test_supported_selection_returns_only_supplied_product(self):
        reply = '{"answer":"selected","selections":[{"candidate_id":1,"evidence":"Acme Widget"}]}'

        self.assertEqual(parse_selection(reply, self.supplied).products, {self.triple})

    def test_none_returns_known_empty_set(self):
        self.assertEqual(parse_selection('{"answer":"none","selections":[]}', self.supplied), Matches(frozenset()))

    def test_foreign_candidate_id_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'not in supplied'):
            parse_selection('{"answer":"selected","selections":[{"candidate_id":2,"evidence":"Acme"}]}', self.supplied)

    def test_candidate_title_is_not_accepted_as_source_evidence(self):
        self.supplied['candidates'][0]['title'] = 'unique editorial title'

        with self.assertRaisesRegex(ValueError, 'verbatim'):
            parse_selection('{"answer":"selected","selections":[{"candidate_id":1,"evidence":"unique editorial title"}]}', self.supplied)

    def test_boolean_candidate_id_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_selection('{"answer":"selected","selections":[{"candidate_id":true,"evidence":"Acme"}]}', self.supplied)

    def test_invalid_json_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_selection('```json\n{}\n```', self.supplied)

    def test_missing_replies_remain_in_full_denominator(self):
        inputs = [{'cve_id': 'target', 'model_input': self.supplied, 'source_unknown': False}]

        counts, statuses = evaluate_replies(inputs, [], {'target': frozenset({self.triple})}, {'target': (day('2024-01-01'), True)})

        self.assertEqual(counts[('kev', '2024', 'full_kit', 'llm-select')]['eligible'], 1)
        self.assertEqual(statuses['missing'], 1)

    def test_handwritten_reply_is_scored_with_product_precision(self):
        inputs = [{'cve_id': 'target', 'model_input': self.supplied, 'source_unknown': False}]
        replies = [{'cve_id': 'target', 'content': '{"answer":"selected","selections":[{"candidate_id":1,"evidence":"Acme Widget"}]}'}]

        counts, statuses = evaluate_replies(inputs, replies, {'target': frozenset({self.triple})}, {'target': (day('2024-01-01'), True)})

        self.assertEqual(counts[('kev', '2024', 'full_kit', 'llm-select')]['true_positive_products'], 1)
        self.assertEqual(counts[('kev', '2024', 'full_kit', 'llm-select')]['predicted_products'], 1)
        self.assertEqual(statuses['valid'], 1)

    def test_valid_none_reply_preserves_unknown_source_state(self):
        inputs = [{'cve_id': 'target', 'model_input': self.supplied, 'source_unknown': True}]
        replies = [{'cve_id': 'target', 'content': '{"answer":"none","selections":[]}'}]

        counts, statuses = evaluate_replies(inputs, replies, {'target': frozenset({self.triple})}, {'target': (day('2024-01-01'), True)})

        self.assertEqual(counts[('kev', '2024', 'full_kit', 'llm-select')]['unknown'], 1)
        self.assertEqual(statuses['valid'], 1)

    def test_duplicate_reply_keys_are_rejected(self):
        reply = {'cve_id': 'target', 'content': '{"answer":"none","selections":[]}'}

        with self.assertRaisesRegex(ValueError, 'duplicate'):
            evaluate_replies([{'cve_id': 'target', 'model_input': self.supplied, 'source_unknown': False}], [reply, reply], {'target': frozenset({self.triple})}, {'target': (1, True)})
