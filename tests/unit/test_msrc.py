from datetime import date
import unittest

from vulnasof.sources.msrc import parse_vulnerability
from support.evidence_builders import msrc_vulnerability


class MsrcTests(unittest.TestCase):
    def test_exploited_at_release_uses_flagged_initial_revision(self):
        vulnerability = msrc_vulnerability()

        observation = parse_vulnerability(vulnerability)

        self.assertEqual(observation['rule'], 'inferred_initial')
        self.assertEqual(observation['day'], date(2025, 1, 14).toordinal())

    def test_explicit_later_revision_overrides_initial_release(self):
        vulnerability = msrc_vulnerability(revisions=[('2025-01-14', 'Information published.'),
            ('2025-02-03', '<p>Updated the Exploitability Index to 0 - Exploitation Detected and <strong>Exploited</strong> to Yes.</p>')])

        observation = parse_vulnerability(vulnerability)

        self.assertEqual(observation['rule'], 'revision_to_yes')
        self.assertEqual(observation['day'], date(2025, 2, 3).toordinal())

    def test_collective_settings_changed_to_yes_are_explicit(self):
        vulnerability = msrc_vulnerability(revisions=[('2025-01-14', 'Information published.'),
            ('2025-01-20', 'Updated the <strong>Publicly Disclosed</strong> and <strong>Exploited</strong> settings to <strong>Yes</strong>.')])

        observation = parse_vulnerability(vulnerability)

        self.assertEqual(observation['day'], date(2025, 1, 20).toordinal())
        self.assertEqual(observation['rule'], 'revision_to_yes')

    def test_not_exploited_has_no_date(self):
        observation = parse_vulnerability(msrc_vulnerability(exploited=False))

        self.assertIsNone(observation['day'])
        self.assertEqual(observation['rule'], 'not_exploited')

    def test_ambiguous_status_correction_does_not_backdate(self):
        vulnerability = msrc_vulnerability(revisions=[('2025-01-14', 'Information published.'),
            ('2025-02-03', 'Updated CVE to correct exploit status.')])

        observation = parse_vulnerability(vulnerability)

        self.assertIsNone(observation['day'])
        self.assertEqual(observation['rule'], 'unresolved_status_change')
        self.assertEqual(len(observation['review']), 1)

    def test_reverted_false_exploitation_does_not_create_label(self):
        vulnerability = msrc_vulnerability(exploited=False, revisions=[
            ('2025-01-14', 'Information published.'), ('2025-02-03', 'Corrected Exploited to No.')])

        observation = parse_vulnerability(vulnerability)

        self.assertIsNone(observation['day'])
        self.assertEqual(observation['rule'], 'not_exploited')
        self.assertEqual(len(observation['review']), 1)

    def test_wrong_threat_type_cannot_establish_exploitation(self):
        vulnerability = msrc_vulnerability()
        vulnerability['Threats'][0]['Type'] = 0

        observation = parse_vulnerability(vulnerability)

        self.assertFalse(observation['exploited'])

    def test_unsorted_revisions_use_earliest_explicit_yes(self):
        vulnerability = msrc_vulnerability(revisions=[('2025-02-03', 'Corrected Exploited to Yes.'),
            ('2025-01-14', 'Information published.'), ('2025-01-20', 'Changed the Exploited flag to Yes.')])

        observation = parse_vulnerability(vulnerability)

        self.assertEqual(observation['day'], date(2025, 1, 20).toordinal())
