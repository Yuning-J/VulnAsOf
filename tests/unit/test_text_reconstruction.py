import unittest

from vulnasof.asof.text import reconstruct_text
from support.text_builders import normalized_event, text_change


class TextReconstructionTests(unittest.TestCase):
    def setUp(self):
        self.publication = 738886

    def test_description_added_at_publication_and_changed_twice_retains_each_day_close(self):
        events = [normalized_event(text_change(3, 'Changed', old='b', new='c')),
                  normalized_event(text_change(2, 'Changed', old='a', new='b')),
                  normalized_event(text_change(1, 'Added', new='a', name='New CVE Received'))]

        points, trust_day, failures = reconstruct_text(self.publication, 'c', events, 'Description')

        self.assertEqual(points, [(self.publication, 'a'), (self.publication + 1, 'b'), (self.publication + 2, 'c')])
        self.assertEqual((trust_day, failures), (0, []))

    def test_removed_and_readded_description_has_an_explicit_absent_interval(self):
        events = [normalized_event(text_change(4, 'Added', new='again')),
                  normalized_event(text_change(2, 'Removed', old='first'))]

        points, _, failures = reconstruct_text(self.publication, 'again', events, 'Description')

        self.assertEqual(points, [(self.publication, 'first'), (self.publication + 1, ''), (self.publication + 3, 'again')])
        self.assertEqual(failures, [])

    def test_no_received_event_assumes_the_residual_description_from_publication(self):
        events = [normalized_event(text_change(3, 'Changed', old='initial', new='final'))]

        points, _, failures = reconstruct_text(self.publication, 'final', events, 'Description')

        self.assertEqual(points, [(self.publication, 'initial'), (self.publication + 2, 'final')])
        self.assertEqual(failures, [])

    def test_failed_undo_hides_earlier_description_until_the_failing_event_day(self):
        events = [normalized_event(text_change(3, 'Changed', old='first', new='wrong'))]

        points, trust_day, failures = reconstruct_text(self.publication, 'snapshot', events, 'Description')

        self.assertEqual(points, [(self.publication, None), (self.publication + 2, 'snapshot')])
        self.assertEqual(trust_day, self.publication + 2)
        self.assertEqual(len(failures), 1)

    def test_same_day_changes_return_only_the_last_text_of_the_day(self):
        events = [normalized_event(text_change(1, 'Changed', old='first', new='last', hour=23)),
                  normalized_event(text_change(1, 'Added', new='first', name='New CVE Received'))]

        points, _, _ = reconstruct_text(self.publication, 'last', events, 'Description')

        self.assertEqual(points, [(self.publication, 'last')])

    def test_events_before_publication_do_not_erase_the_publication_day_state(self):
        events = [normalized_event(text_change(1, 'Added', new='early', name='New CVE Received'))]

        points, _, _ = reconstruct_text(self.publication + 1, 'early', events, 'Description')

        self.assertEqual(points, [(self.publication + 1, 'early')])

    def test_cwe_first_appears_on_its_addition_day(self):
        events = [normalized_event(text_change(3, 'Added', new='NIST CWE-79', kind='CWE'))]

        points, _, failures = reconstruct_text(self.publication, ['CWE-79'], events, 'CWE')

        self.assertEqual(points, [(self.publication, []), (self.publication + 2, ['CWE-79'])])
        self.assertEqual(failures, [])

    def test_two_sources_with_the_same_cwe_undo_independently(self):
        events = [normalized_event(text_change(3, 'Added', new='NIST CWE-79', kind='CWE')),
                  normalized_event(text_change(2, 'Added', new='CWE-79', kind='CWE'))]

        points, _, failures = reconstruct_text(self.publication, ['CWE-79'], events, 'CWE')

        self.assertEqual(points, [(self.publication, []), (self.publication + 1, ['CWE-79'])])
        self.assertEqual(failures, [])

    def test_cwe_change_preserves_other_assignments(self):
        events = [normalized_event(text_change(3, 'Changed', old='NIST CWE-20', new='NIST CWE-79', kind='CWE'))]

        points, _, _ = reconstruct_text(self.publication, ['CWE-79', 'CWE-89'], events, 'CWE')

        self.assertEqual(points, [(self.publication, ['CWE-20', 'CWE-89']), (self.publication + 2, ['CWE-79', 'CWE-89'])])

    def test_pseudo_cwes_mean_no_numeric_assignment(self):
        events = [normalized_event(text_change(2, 'Changed', old='NIST NVD-CWE-noinfo', new='NIST CWE-79', kind='CWE'))]

        points, _, failures = reconstruct_text(self.publication, ['CWE-79'], events, 'CWE')

        self.assertEqual(points, [(self.publication, []), (self.publication + 1, ['CWE-79'])])
        self.assertEqual(failures, [])

    def test_malformed_history_marks_the_earlier_value_unknown(self):
        change = text_change(3, 'Changed')
        change['details'] = [{'type': 'Description'}]

        points, _, failures = reconstruct_text(self.publication, 'current', [normalized_event(change)], 'Description')

        self.assertEqual(points[0], (self.publication, None))
        self.assertEqual(len(failures), 1)

    def test_failed_cwe_undo_is_independent_of_description_trust(self):
        events = [normalized_event(text_change(3, 'Added', new='NIST CWE-79', kind='CWE'))]

        points, _, failures = reconstruct_text(self.publication, [], events, 'CWE')
        descriptions, _, description_failures = reconstruct_text(self.publication, 'known', events, 'Description')

        self.assertEqual(points[0][1], None)
        self.assertEqual(len(failures), 1)
        self.assertEqual(descriptions, [(self.publication, 'known')])
        self.assertEqual(description_failures, [])
