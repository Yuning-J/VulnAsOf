import unittest

from experiments.cwe_availability import attribute_sources, specificity

USAGES = {'CWE-787': 'Allowed', 'CWE-20': 'Discouraged', 'CWE-1218': 'Prohibited'}


def added(identifiers, source):
    return {'kind': 'CWE', 'bad': False, 'action': 'Added', 'old': None, 'new': identifiers, 'new_source': source}


class SpecificityTests(unittest.TestCase):
    def test_one_allowed_identifier_makes_the_list_specific(self):
        self.assertEqual(specificity(['CWE-20', 'CWE-787'], USAGES), 'specific')

    def test_discouraged_and_prohibited_identifiers_are_broad(self):
        self.assertEqual(specificity(['CWE-20', 'CWE-1218'], USAGES), 'broad')

    def test_empty_list_has_no_cwe(self):
        self.assertEqual(specificity([], USAGES), 'none')


class AttributeSourcesTests(unittest.TestCase):
    def test_identifier_added_by_cna_before_the_day_is_attributed_to_the_cna(self):
        events = [('2025-01-01T10:00:00', [added(['CWE-787'], 'psirt@example.com')]),
                  ('2025-01-09T10:00:00', [added(['CWE-787'], 'nvd@nist.gov')])]

        classes = attribute_sources(events, ['CWE-787'], 739252)

        self.assertEqual(classes, {'cna'})

    def test_identifier_without_a_recorded_event_is_unattributed(self):
        classes = attribute_sources([], ['CWE-787'], 739252)

        self.assertEqual(classes, {'unattributed'})


if __name__ == '__main__':
    unittest.main()
