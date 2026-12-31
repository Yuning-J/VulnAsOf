import unittest

from tests.support.recovery_builders import recovery_example
from vulnasof.matching.identifier_candidates import source_candidates
from vulnasof.matching.llm_selection import cpe_name


class IdentifierCandidateTests(unittest.TestCase):
    def test_affected_cpe_strings_retrieve_both_bindings_without_name_search(self):
        app = ('a', 'acme', 'widget')
        platform = ('o', 'acme', 'os')
        dictionary, _, _ = recovery_example([(app, 1), (platform, 1)])
        affected = [(1, [{'affected': {'cpes': [cpe_name(app), 'cpe:/o:acme:os:2.1']}}])]

        candidates = source_candidates(dictionary, 1, affected, ())

        self.assertEqual(candidates.candidates, [app, platform])

    def test_adp_applicability_prioritizes_only_positive_vulnerable_matches(self):
        app = ('a', 'acme', 'widget')
        prerequisite = ('o', 'acme', 'platform')
        excluded = ('h', 'acme', 'hardware')
        dictionary, _, _ = recovery_example([(app, 1), (prerequisite, 1), (excluded, 1)])
        nodes = [{'nodes': [{'cpeMatch': [
            {'criteria': cpe_name(app), 'vulnerable': True},
            {'criteria': cpe_name(prerequisite), 'vulnerable': False},
        ]}, {'negate': True, 'cpeMatch': [{'criteria': cpe_name(excluded), 'vulnerable': True}]}]}]

        candidates = source_candidates(dictionary, 1, (), [(1, nodes)])

        self.assertEqual(candidates.candidates, [app])

    def test_package_identifiers_use_exact_normalized_vendor_and_product(self):
        scoped = ('a', 'acme', 'widget_bundle')
        repository = ('a', 'owner', 'repo')
        purl_field = ('a', 'third', 'lib')
        near = ('a', 'acme', 'widget_bundles')
        dictionary, _, _ = recovery_example([(scoped, 1), (repository, 1), (purl_field, 1), (near, 1)])
        affected = [(1, [
            {'affected': {'packageName': '@Acme/widget-bundle', 'vendor': 'unrelated'}},
            {'affected': {'packageName': 'repo', 'collectionURL': 'https://github.com/Owner/repo.git'}},
            {'affected': {'packageURL': 'pkg:maven/Third/lib@1.2.0'}},
        ])]

        candidates = source_candidates(dictionary, 1, affected, ())

        self.assertEqual(candidates.candidates, [scoped, repository, purl_field])

    def test_unavailable_identifiers_are_extensions_excluded_from_candidates(self):
        future = ('a', 'acme', 'future')
        missing = ('a', 'acme', 'missing')
        dictionary, _, _ = recovery_example([(future, 3)])
        affected = [(2, [{'affected': {'cpes': [cpe_name(future), cpe_name(missing)],
                                      'packageName': 'future', 'vendor': 'Acme Inc.'}}])]

        candidates = source_candidates(dictionary, 2, affected, ())

        self.assertEqual(candidates.candidates, [])
        self.assertEqual(candidates.cpe_extensions, {future, missing})
        self.assertEqual(candidates.package_extensions, {('acme', 'future')})

    def test_future_and_replaced_source_fields_are_ignored(self):
        app = ('a', 'acme', 'widget')
        dictionary, _, _ = recovery_example([(app, 1)])
        future = [{'affected': {'cpes': [cpe_name(app)], 'purl': 'pkg:npm/acme/widget'}}]
        nodes = [{'cpeMatch': [{'criteria': cpe_name(app), 'vulnerable': True}]}]

        candidates = source_candidates(dictionary, 2, [(1, future), (2, []), (3, future)], [(3, nodes)])

        self.assertEqual(candidates.candidates, [])
        self.assertEqual(candidates.cpe_extensions | candidates.package_extensions, set())

    def test_wildcard_criteria_do_not_create_product_identities(self):
        app = ('a', 'acme', 'widget')
        dictionary, _, _ = recovery_example([(app, 1)])
        wildcard = cpe_name(('a', 'acme', 'widget*'))
        affected = [(1, [{'affected': {'cpes': [wildcard, 'cpe:/a:acme:widget%02'],
                                      'packageName': 'widget*', 'vendor': 'acme'}}])]

        candidates = source_candidates(dictionary, 1, affected, ())

        self.assertEqual((candidates.candidates, candidates.cpe_extensions, candidates.package_extensions),
                         ([], set(), set()))
