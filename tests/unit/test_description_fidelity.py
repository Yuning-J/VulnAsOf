import unittest

from experiments.description_fidelity import description_conflicts, first_later_change, received_comparisons


class DescriptionFidelityTests(unittest.TestCase):
    def setUp(self):
        self.publication = 738886

    def test_received_text_superseded_on_publication_day_is_a_comparison_mismatch(self):
        events = [('2024-01-01T01:00:00', 'a', 'New CVE Received', [{'action': 'Added', 'newValue': 'first'}]),
                  ('2024-01-01T23:00:00', 'b', 'CVE Modified', [{'action': 'Changed', 'oldValue': 'first', 'newValue': 'last'}])]

        comparisons = received_comparisons('CVE-2024-0001', self.publication, 'last', 0, events)

        self.assertEqual(comparisons[0]['classification'], 'superseded_before_publication_day_close')
        self.assertEqual(comparisons[0]['received_text'], 'first')
        self.assertEqual(comparisons[0]['independent_day_close_text'], 'last')

    def test_received_event_after_publication_does_not_define_publication_day_text(self):
        events = [('2024-01-02T01:00:00', 'a', 'New CVE Received', [{'action': 'Added', 'newValue': 'later'}])]

        comparisons = received_comparisons('CVE-2024-0001', self.publication, '', 0, events)

        self.assertEqual(comparisons[0]['classification'], 'received_after_publication_day')
        self.assertIsNone(comparisons[0]['independent_day_close_text'])

    def test_conservative_unknown_is_reported_as_a_mismatch_without_changing_the_target(self):
        events = [('2024-01-01T01:00:00', 'a', 'New CVE Received', [{'action': 'Added', 'newValue': 'first'}])]

        comparisons = received_comparisons('CVE-2024-0001', self.publication, None, self.publication + 2, events)

        self.assertEqual(comparisons[0]['classification'], 'conservative_unknown')
        self.assertEqual(comparisons[0]['received_text'], 'first')
        self.assertIsNone(comparisons[0]['reconstructed_publication_text'])

    def test_unexplained_known_disagreement_remains_a_failure_to_investigate(self):
        events = [('2024-01-01T01:00:00', 'a', 'New CVE Received', [{'action': 'Added', 'newValue': 'first'}])]

        comparisons = received_comparisons('CVE-2024-0001', self.publication, 'wrong', 0, events)

        self.assertEqual(comparisons[0]['classification'], 'unexplained')

    def test_first_change_uses_day_close_points_and_does_not_count_unknown_as_a_change(self):
        points = [(self.publication, 'first'), (self.publication + 2, None), (self.publication + 5, 'changed')]

        days = first_later_change(points, self.publication, 'first')

        self.assertEqual(days, 5)

    def test_cwe_first_appearance_skips_empty_states(self):
        points = [(self.publication, []), (self.publication + 2, []), (self.publication + 3, ['CWE-79'])]

        days = first_later_change(points, self.publication, [], require_nonempty=True)

        self.assertEqual(days, 3)

    def test_history_chain_conflicts_preserve_both_exact_strings(self):
        events = [('2024-01-01T01:00:00', 'a', 'New CVE Received', [{'action': 'Added', 'newValue': 'café'}]),
                  ('2024-01-02T01:00:00', 'b', 'CVE Modified', [{'action': 'Changed', 'oldValue': 'caf?', 'newValue': 'final'}])]

        conflicts = description_conflicts(events, 'final')

        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0]['kind'], 'history_chain')
        self.assertEqual(conflicts[0]['previous_history_text'], 'café')
        self.assertEqual(conflicts[0]['old_value'], 'caf?')

    def test_snapshot_disagreement_is_distinct_from_a_broken_history_chain(self):
        events = [('2024-01-01T01:00:00', 'a', 'New CVE Received', [{'action': 'Added', 'newValue': 'text '}])]

        conflicts = description_conflicts(events, 'text')

        self.assertEqual(conflicts, [{'kind': 'history_snapshot_terminal', 'last_history_text': 'text ', 'snapshot_text': 'text'}])

    def test_consistent_history_and_snapshot_have_no_conflict(self):
        events = [('2024-01-01T01:00:00', 'a', 'New CVE Received', [{'action': 'Added', 'newValue': 'first'}]),
                  ('2024-01-02T01:00:00', 'b', 'CVE Modified', [{'action': 'Changed', 'oldValue': 'first', 'newValue': 'final'}])]

        conflicts = description_conflicts(events, 'final')

        self.assertEqual(conflicts, [])
