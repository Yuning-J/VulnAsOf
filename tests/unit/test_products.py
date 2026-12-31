from datetime import date
import unittest

from vulnasof.asof.product_reconstruction import reconstruct_affected, reconstruct_configurations, value_on
from vulnasof.sources.affected_products import has_affected, parse_record_affected
from vulnasof.sources.product_history import parse_configuration_text, parse_feed_configurations, parse_product_details
from support.product_builders import affected_event, configuration, configuration_text, product_event


class ProductTests(unittest.TestCase):
    def setUp(self):
        self.publication = date(2024, 1, 1).toordinal()

    def test_initial_analysis_addition_is_absent_the_day_before(self):
        points, trust, failures, branch = reconstruct_configurations(self.publication, configuration(), [product_event(3, new=configuration_text())])
        self.assertEqual(value_on(points, self.publication + 1), [])
        self.assertEqual(value_on(points, self.publication + 2), configuration())
        self.assertEqual((trust, failures, branch), (0, [], 'events_empty_baseline'))

    def test_two_changes_recover_all_three_states(self):
        events = [product_event(4, 'Changed', configuration_text('two'), configuration_text('three')),
                  product_event(3, 'Changed', configuration_text(), configuration_text('two')),
                  product_event(2, new=configuration_text())]
        points, trust, failures, branch = reconstruct_configurations(self.publication, configuration('three'), events)
        self.assertEqual(points, [(self.publication, []), (self.publication + 1, configuration()),
                                  (self.publication + 2, configuration('two')), (self.publication + 3, configuration('three'))])
        self.assertEqual(failures, [])

    def test_removed_and_readded_configurations_have_an_empty_interval(self):
        events = [product_event(4, new=configuration_text()), product_event(3, 'Removed', old=configuration_text()), product_event(2, new=configuration_text())]
        points, trust, failures, branch = reconstruct_configurations(self.publication, configuration(), events)
        self.assertEqual(value_on(points, self.publication + 2), [])
        self.assertEqual(value_on(points, self.publication + 3), configuration())
        self.assertEqual(failures, [])

    def test_failed_undo_hides_earlier_values_but_keeps_change_day(self):
        points, trust, failures, branch = reconstruct_configurations(self.publication, configuration('terminal'), [product_event(3, 'Changed', configuration_text(), configuration_text('wrong'))])
        self.assertIsNone(value_on(points, self.publication + 1))
        self.assertEqual(value_on(points, self.publication + 2), configuration('terminal'))
        self.assertEqual(trust, self.publication + 2)
        self.assertEqual(len(failures), 1)

    def test_no_events_assumes_final_state_from_publication(self):
        points, trust, failures, branch = reconstruct_configurations(self.publication, configuration(), [])
        self.assertEqual(points, [(self.publication, configuration())])
        self.assertEqual(branch, 'no_events_final_at_publication')

    def test_event_baseline_is_empty_even_when_old_state_is_nonempty(self):
        points, trust, failures, branch = reconstruct_configurations(self.publication, configuration('two'), [product_event(3, 'Changed', configuration_text(), configuration_text('two'))])
        self.assertEqual(points[0], (self.publication, []))
        self.assertEqual(failures, [])

    def test_received_origin_rejects_unexplained_terminal_configurations(self):
        event = product_event(1, name='New CVE Received')
        event['details'] = []
        points, trust, failures, branch = reconstruct_configurations(self.publication, configuration(), [event])
        self.assertEqual(branch, 'received_empty_origin')
        self.assertEqual(len(failures), 1)

    def test_day_close_keeps_the_last_event_even_with_repeated_changes(self):
        events = [product_event(2, 'Changed', configuration_text(), configuration_text('two'), hour=12), product_event(2, new=configuration_text())]
        points, trust, failures, branch = reconstruct_configurations(self.publication, configuration('two'), events)
        self.assertEqual(value_on(points, self.publication + 1), configuration('two'))
        self.assertEqual(failures, [])

    def test_after_horizon_event_is_undone_before_selecting_earlier_points(self):
        events = [product_event(5, 'Changed', configuration_text(), configuration_text('two')), product_event(2, new=configuration_text())]
        points, trust, failures, branch = reconstruct_configurations(self.publication, configuration('two'), events)
        self.assertEqual(value_on(points, self.publication + 2), configuration())

    def test_affected_modified_notice_cannot_supply_old_products(self):
        record = {'published_day': self.publication, 'updated_day': self.publication + 2, 'products': ['final']}
        points, branch, trust = reconstruct_affected(self.publication, record, [affected_event(2, True)])
        self.assertIsNone(value_on(points, self.publication + 1))
        self.assertEqual(value_on(points, self.publication + 2), ['final'])
        self.assertEqual(branch, 'opaque_history_terminal_bound')

    def test_affected_without_history_is_an_explicit_publication_assumption(self):
        record = {'published_day': self.publication + 1, 'updated_day': self.publication + 3, 'products': ['final']}
        points, branch, trust = reconstruct_affected(self.publication, record, [])
        self.assertEqual(value_on(points, self.publication), [])
        self.assertEqual(value_on(points, self.publication + 1), ['final'])
        self.assertEqual(branch, 'publication_assumption')

    def test_affected_notice_validates_link_identifier(self):
        change = {'cveId': 'CVE-2024-9999', 'details': [{'type': 'Affected', 'action': 'Added', 'newValue': affected_event(1)['details'][0]['text']}]}
        with self.assertRaises(ValueError):
            parse_product_details(change)

    def test_tree_parser_preserves_prerequisites_and_both_version_bounds(self):
        text = 'AND\n     OR\n          *cpe:2.3:o:vendor:firmware:*:*:*:*:*:*:*:* versions from (including) 1 up to (excluding) 2\n     OR\n          cpe:2.3:h:vendor:device:-:*:*:*:*:*:*:*'
        roots = parse_configuration_text(text)
        self.assertEqual(roots[0]['operator'], 'AND')
        matches = []
        for child in roots[0]['children']:
            matches.extend(child['matches'])
        self.assertEqual(sum(match['vulnerable'] for match in matches), 1)
        firmware = next(match for match in matches if match['vulnerable'])
        self.assertEqual(firmware['versionStartIncluding'], '1')
        self.assertEqual(firmware['versionEndExcluding'], '2')
        self.assertEqual(firmware['product'], ['o', 'vendor', 'firmware'])

    def test_feed_and_history_are_equal_despite_match_ids_and_order(self):
        criteria = 'cpe:2.3:a:vendor:one:*:*:*:*:*:*:*:*'
        feed = [{'nodes': [{'operator': 'OR', 'negate': False, 'cpeMatch': [{'criteria': criteria, 'vulnerable': True, 'matchCriteriaId': 'ignored'}]}]}]
        self.assertEqual(parse_feed_configurations(feed), configuration())

    def test_feed_negation_is_retained(self):
        roots = parse_feed_configurations([{'operator': 'AND', 'negate': True, 'nodes': []}])
        self.assertTrue(roots[0]['negate'])

    def test_malformed_configuration_produces_auditable_unknown(self):
        event = product_event(2, new='OR\n     *not-a-cpe')
        points, trust, failures, branch = reconstruct_configurations(self.publication, [], [event])
        self.assertIsNone(points[0][1])
        self.assertIn('malformed detail', failures[0][-1])

    def test_placeholder_affected_entry_does_not_count_as_product_coverage(self):
        record = {'cveMetadata': {'cveId': 'CVE-2024-0001', 'datePublished': '2024-01-01'},
                  'containers': {'cna': {'affected': [{'vendor': 'n/a', 'product': 'n/a', 'versions': [{'status': 'affected'}]}]}}}
        identifier, affected = parse_record_affected(record)
        self.assertFalse(has_affected(affected['products']))
        self.assertEqual(affected['products'][0]['affected']['product'], 'n/a')

    def test_empty_feed_bound_is_preserved_for_audit(self):
        criteria = 'cpe:2.3:a:vendor:one:*:*:*:*:*:*:*:*'
        feed = [{'nodes': [{'operator': 'OR', 'cpeMatch': [{'criteria': criteria, 'vulnerable': True, 'versionStartIncluding': ''}]}]}]
        self.assertEqual(parse_feed_configurations(feed)[0]['matches'][0]['versionStartIncluding'], '')

    def test_received_mismatch_preserves_terminal_state_at_received_day_close(self):
        event = product_event(3, name='New CVE Received')
        event['details'] = []
        points, trust, failures, branch = reconstruct_configurations(self.publication, configuration(), [event])
        self.assertIsNone(value_on(points, self.publication + 1))
        self.assertEqual(value_on(points, self.publication + 2), configuration())
        self.assertEqual(trust, self.publication + 2)

    def test_record_retains_adp_default_status_and_malformed_cpe_evidence(self):
        record = {'cveMetadata': {'cveId': 'CVE-2024-0001', 'datePublished': '2024-01-01', 'dateUpdated': '2024-01-02'},
                  'containers': {'adp': [{'providerMetadata': {'orgId': 'provider', 'dateUpdated': '2024-01-03'},
                                          'affected': [{'product': 'Widget', 'defaultStatus': 'affected', 'cpes': ['cpe:2.3:broken']}]}]}}
        identifier, affected = parse_record_affected(record)
        self.assertTrue(has_affected(affected['products']))
        self.assertEqual(affected['updated_day'], self.publication + 2)
        self.assertEqual(affected['products'][0]['source'], 'adp')
        self.assertEqual(len(affected['products'][0]['cpe_errors']), 1)
        self.assertEqual(affected['products'][0]['cpe_products'], [])

    def test_valid_cpe_can_supply_a_product_when_text_name_is_placeholder(self):
        record = {'cveMetadata': {'cveId': 'CVE-2024-0001', 'datePublished': '2024-01-01'},
                  'containers': {'cna': {'affected': [{'product': 'n/a', 'cpes': ['cpe:2.3:a:vendor:one:*:*:*:*:*:*:*:*'], 'versions': [{'version': '*', 'status': 'affected'}]}]}}}
        identifier, affected = parse_record_affected(record)
        self.assertTrue(has_affected(affected['products']))
        self.assertEqual(affected['products'][0]['cpe_products'], [['a', 'vendor', 'one']])

    def test_no_record_is_unknown_even_without_notices(self):
        points, branch, trust = reconstruct_affected(self.publication, None, [])
        self.assertEqual(points, [(self.publication, None)])
        self.assertEqual(branch, 'record_missing')

    def test_configuration_duplicates_are_undone_with_multiplicity(self):
        events = [product_event(3, new=configuration_text()), product_event(2, new=configuration_text())]
        points, trust, failures, branch = reconstruct_configurations(self.publication, configuration() * 2, events)
        self.assertEqual(value_on(points, self.publication + 1), configuration())
        self.assertEqual(len(value_on(points, self.publication + 2)), 2)
        self.assertEqual(failures, [])

    def test_removed_affected_notice_remains_opaque(self):
        text = affected_event(2, True)['details'][0]['text'].replace('modified.', 'removed.')
        details = parse_product_details({'cveId': 'CVE-2024-0001', 'details': [{'type': 'Affected', 'action': 'Added', 'newValue': text}]})
        self.assertEqual(details[0]['notice'], 'removed')
        self.assertEqual(details[0]['text'], text)

    def test_escaped_colon_remains_in_product_attribute(self):
        roots = parse_configuration_text('OR\n     *cpe:2.3:a:vendor:one\\:two:*:*:*:*:*:*:*:*')
        self.assertEqual(roots[0]['matches'][0]['product'], ['a', 'vendor', 'one\\:two'])

    def test_partial_or_remap_preserves_unmentioned_matches(self):
        final = parse_configuration_text(configuration_text('two') + '\n     *cpe:2.3:a:vendor:unchanged:*:*:*:*:*:*:*:*')
        original_text = configuration_text() + '\n     *cpe:2.3:a:vendor:unchanged:*:*:*:*:*:*:*:*'
        events = [product_event(3, 'Changed', configuration_text(), configuration_text('two')), product_event(2, new=original_text)]
        points, trust, failures, branch = reconstruct_configurations(self.publication, final, events)
        self.assertEqual(failures, [])
        self.assertEqual(value_on(points, self.publication + 2), final)
        self.assertEqual(value_on(points, self.publication + 1), parse_configuration_text(original_text))
        self.assertEqual(points[0][1], [])

    def test_ambiguous_partial_or_remap_sets_a_trust_boundary(self):
        final = parse_configuration_text(configuration_text('two') + '\n     *cpe:2.3:a:vendor:unchanged:*:*:*:*:*:*:*:*') * 2
        original_text = configuration_text() + '\n     *cpe:2.3:a:vendor:unchanged:*:*:*:*:*:*:*:*'
        events = [product_event(3, 'Changed', configuration_text(), configuration_text('two')), product_event(2, new=original_text)]
        points, trust, failures, branch = reconstruct_configurations(self.publication, final, events)
        self.assertIsNone(value_on(points, self.publication + 1))
        self.assertEqual(failures[0][-1], 'ambiguous partial OR edit')

    def test_partial_or_remap_can_locate_a_nested_or_node(self):
        final = parse_configuration_text('AND\n     OR\n          *cpe:2.3:a:vendor:two:*:*:*:*:*:*:*:*\n          *cpe:2.3:a:vendor:unchanged:*:*:*:*:*:*:*:*\n     OR\n          cpe:2.3:h:vendor:hardware:*:*:*:*:*:*:*:*')
        points, trust, failures, branch = reconstruct_configurations(self.publication, final, [product_event(3, 'Changed', configuration_text(), configuration_text('two'))])
        self.assertEqual(failures, [])
        self.assertEqual(value_on(points, self.publication + 2), final)

    def test_length_capped_history_is_unknown_even_with_a_parseable_prefix(self):
        text = configuration_text()
        capped = text + ' ' * (32000 - len(text))
        with self.assertRaisesRegex(ValueError, 'may be truncated'):
            parse_configuration_text(capped)

    def test_intact_history_larger_than_the_observed_cap_is_supported(self):
        match = '\n     *cpe:2.3:a:vendor:one:*:*:*:*:*:*:*:*'
        text = 'OR' + match * 1000
        self.assertGreater(len(text), 32000)
        self.assertEqual(len(parse_configuration_text(text)[0]['matches']), 1000)

    def test_history_punctuation_spelling_matches_feed_escaping(self):
        plain = 'cpe:2.3:o:vendor:firmware:1.0(9502)+beta/x:*:*:*:*:*:*:*'
        escaped = plain.replace('(', '\\(').replace(')', '\\)').replace('+', '\\+').replace('/', '\\/')
        history = parse_configuration_text('OR\n     *' + plain)
        feed = parse_feed_configurations([{'nodes': [{'operator': 'OR', 'cpeMatch': [{'criteria': escaped, 'vulnerable': True}]}]}])
        self.assertEqual(history, feed)
        self.assertEqual(history[0]['matches'][0]['criteria'], escaped)

    def test_literal_wildcard_and_hyphen_keep_their_escape(self):
        plain = parse_configuration_text('OR\n     *cpe:2.3:a:vendor:*:-:*:*:*:*:*:*:*')
        literal = parse_configuration_text('OR\n     *cpe:2.3:a:vendor:\\*:\\-:*:*:*:*:*:*:*')
        self.assertNotEqual(plain, literal)
        self.assertIn('\\*', literal[0]['matches'][0]['criteria'])
        self.assertIn('\\-', literal[0]['matches'][0]['criteria'])
