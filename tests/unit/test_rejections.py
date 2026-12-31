import unittest

from vulnasof.sources.rejections import classify_rejection
from support.feed_builders import feed_cve
from support.text_builders import text_change


def compact_change(change):
    return {'created': change['created'], 'change_id': change['cveChangeId'],
            'event_name': change['eventName'], 'details': change['details']}


class RejectionTests(unittest.TestCase):
    def setUp(self):
        self.record = {'cve_id': 'CVE-2024-0001', 'published': '2024-01-01'}

    def test_public_received_description_and_later_rejection_establish_a_backlog_interval(self):
        origin = compact_change(text_change(1, 'Added', new='public', name='New CVE Received'))
        rejection = compact_change(text_change(22, 'Added', name='CVE Rejected'))
        rejection['details'] = []

        decision = classify_rejection(self.record, [origin, rejection])

        self.assertEqual(decision['classification'], 'public_before_rejection')
        self.assertEqual(decision['rejected_day'] - decision['published_day'], 21)

    def test_rejected_received_description_never_enters_the_backlog(self):
        origin = compact_change(text_change(1, 'Added', new='Rejected reason: duplicate', name='New CVE Received'))

        decision = classify_rejection(self.record, [origin])

        self.assertEqual(decision['classification'], 'rejected_on_receipt')

    def test_current_rejected_status_with_no_rejection_event_stays_unclassified(self):
        origin = compact_change(text_change(1, 'Added', new='public', name='New CVE Received'))

        decision = classify_rejection(self.record, [origin])

        self.assertEqual(decision['classification'], 'unclassified')
        self.assertEqual(decision['rejected_day'], 0)

    def test_old_public_description_changed_to_rejected_on_the_status_day_is_evidence(self):
        rejection = compact_change(text_change(22, 'Added', name='CVE Rejected'))
        rejection['details'] = []
        description = compact_change(text_change(22, 'Changed', old='public', new='** REJECT ** duplicate', hour=1))

        decision = classify_rejection(self.record, [rejection, description])

        self.assertEqual(decision['classification'], 'public_before_rejection')

    def test_deprecated_description_is_not_evidence_of_a_public_vulnerability(self):
        rejection = compact_change(text_change(22, 'Added', name='CVE Rejected'))
        rejection['details'] = []
        description = compact_change(text_change(22, 'Changed', old='DEPRECATED. Duplicate', new='** REJECT ** duplicate', hour=1))

        decision = classify_rejection(self.record, [rejection, description])

        self.assertEqual(decision['classification'], 'unclassified')

    def test_multiple_status_episodes_are_not_collapsed_into_one_guessed_interval(self):
        origin = compact_change(text_change(1, 'Added', new='public', name='New CVE Received'))
        rejection = compact_change(text_change(2, 'Added', name='CVE Rejected'))
        unrejection = compact_change(text_change(3, 'Added', name='CVE Unrejected'))

        decision = classify_rejection(self.record, [origin, rejection, unrejection])

        self.assertEqual(decision['classification'], 'unclassified')

    def test_complete_rejection_and_unrejection_cycles_retain_the_inactive_interval(self):
        origin = compact_change(text_change(1, 'Added', new='public', name='New CVE Received'))
        rejection = compact_change(text_change(2, 'Added', name='CVE Rejected'))
        unrejection = compact_change(text_change(3, 'Added', name='CVE Unrejected'))
        final = compact_change(text_change(4, 'Added', name='CVE Rejected'))

        decision = classify_rejection(self.record, [origin, rejection, unrejection, final])

        self.assertEqual(decision['classification'], 'public_before_rejection')
        self.assertEqual(decision['rejected_day'], 738889)
        self.assertEqual(decision['pauses'], [[738887, 738888]])

    def test_repeated_rejection_notification_does_not_extend_the_public_interval(self):
        origin = compact_change(text_change(1, 'Added', new='public', name='New CVE Received'))
        first = compact_change(text_change(2, 'Added', name='CVE Rejected'))
        repeated = compact_change(text_change(4, 'Added', name='CVE Rejected'))

        decision = classify_rejection(self.record, [origin, first, repeated])

        self.assertEqual(decision['classification'], 'public_before_rejection')
        self.assertEqual(decision['rejected_day'], 738887)

    def test_withdrawal_text_on_an_earlier_day_than_status_is_left_unclassified(self):
        origin = compact_change(text_change(1, 'Added', new='public', name='New CVE Received'))
        text = compact_change(text_change(2, 'Changed', old='public', new='Rejected reason: duplicate'))
        status = compact_change(text_change(4, 'Added', name='CVE Rejected'))

        decision = classify_rejection(self.record, [origin, text, status])

        self.assertEqual(decision['classification'], 'unclassified')
        self.assertEqual(decision['date_conflicts'], [['2024-01-02T00:00:00', '2024-01-04T00:00:00']])

    def test_withdrawal_text_and_status_hours_apart_on_one_utc_day_have_one_exit_day(self):
        origin = compact_change(text_change(1, 'Added', new='public', name='New CVE Received'))
        text = compact_change(text_change(2, 'Changed', old='public', new='Rejected reason: duplicate'))
        status = compact_change(text_change(2, 'Added', name='CVE Rejected', hour=2))

        decision = classify_rejection(self.record, [origin, text, status])

        self.assertEqual(decision['classification'], 'public_before_rejection')
        self.assertEqual(decision['rejected_day'], 738887)
