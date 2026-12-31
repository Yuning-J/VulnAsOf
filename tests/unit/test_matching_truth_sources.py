"""Fixed source projection and package vocabulary tests."""
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from experiments.matching_truth_sources import (
    MAPPING_CUTOFF, learn_mapping, read_debian, read_ghsa, read_msrc, union_truth,
)


class MatchingTruthSourceTests(unittest.TestCase):
    def test_cvrf_uses_latest_month_and_records_products_without_cpe(self):
        with tempfile.TemporaryDirectory() as directory:
            january = Path(directory) / '2024-Jan.json'
            february = Path(directory) / '2024-Feb.json'
            cve = 'CVE-2024-1000'
            january.write_text(json.dumps(cvrf(cve, 'Previous', ['with-cpe'])))
            february.write_text(json.dumps(cvrf(cve, r'New\:Name', ['with-cpe', 'without-cpe'])))

            facts = read_msrc([february, january])

        self.assertEqual(facts, {cve: ('2024-Feb', frozenset({('a', 'example', r'new\:name')}),
                                       [('without-cpe', 'Product without CPE')])})

    def test_ghsa_includes_cve_aliases_from_reviewed_advisories_only(self):
        reviewed, unreviewed = 'CVE-2024-1001', 'CVE-2024-1002'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'advisories.tar.gz'
            with tarfile.open(path, 'w:gz') as archive:
                write_advisory(archive, 'github-reviewed', reviewed)
                write_advisory(archive, 'unreviewed', unreviewed)

            packages = read_ghsa(path)

        self.assertEqual(packages, {reviewed: {('ghsa', 'PyPI', 'example')}})

    def test_debian_places_all_unaffected_releases_in_separate_counts(self):
        excluded, included = 'CVE-2024-1003', 'CVE-2024-1004'
        entries = {'example': {
            excluded: {'releases': {'bookworm': {'status': 'not-affected'},
                                    'bullseye': {'status': 'resolved', 'fixed_version': '0'}}},
            included: {'releases': {'bookworm': {'status': 'resolved', 'fixed_version': '0'},
                                    'bullseye': {'status': 'open'}}},
        }}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'tracker.json'
            path.write_text(json.dumps(entries))

            affected, not_affected = read_debian(path)

        self.assertEqual((affected, not_affected), ({included: {('debian', 'Debian', 'example')}},
                                                  {excluded: {('debian', 'Debian', 'example')}}))

    def test_mapping_requires_both_support_and_purity_thresholds(self):
        for support, denominator, retained in ((2, 2, False), (3, 3, True), (4, 5, True), (4, 6, False)):
            with self.subTest(support=support, denominator=denominator):
                identity, triple, packages, published, nvd = training_fixture(support, denominator)

                mapping, _ = learn_mapping(packages, published, nvd)

                expected = {identity: (triple, support, denominator)} if retained else {}
                self.assertEqual(mapping, expected)

    def test_mapping_excludes_publications_at_the_training_boundary(self):
        identity, triple, packages, published, nvd = training_fixture(2, 2)
        future = 'CVE-2024-2000'
        packages[future] = {identity}
        published[future] = MAPPING_CUTOFF
        nvd[future] = {triple}

        mapping, training = learn_mapping(packages, published, nvd)

        self.assertEqual((mapping, training), ({}, set(packages) - {future}))

    def test_union_preserves_independent_products_without_nvd_truth(self):
        microsoft = frozenset({('o', 'microsoft', 'windows')})
        packages = frozenset({('a', 'example', 'product')})

        truth = union_truth(frozenset(), microsoft, packages)

        self.assertEqual(truth, frozenset({('o', 'microsoft', 'windows'), ('a', 'example', 'product')}))


def cvrf(cve, product, affected):
    return {'ProductTree': {'FullProductName': [
        {'ProductID': 'with-cpe', 'Value': product, 'CPE': f'cpe:2.3:a:EXAMPLE:{product}:*:*:*:*:*:*:*:*'},
        {'ProductID': 'without-cpe', 'Value': 'Product without CPE'},
        {'ProductID': 'other-status', 'Value': 'Other product', 'CPE': 'cpe:2.3:a:example:other:*:*:*:*:*:*:*:*'},
    ]}, 'Vulnerability': [{'CVE': cve, 'ProductStatuses': [
        {'Type': 3, 'ProductID': affected}, {'Type': 1, 'ProductID': ['other-status']},
    ]}]}


def write_advisory(archive, review_status, cve):
    advisory = {'aliases': ['GHSA-xxxx-xxxx-xxxx', cve],
                'affected': [{'package': {'ecosystem': 'PyPI', 'name': 'example'}}]}
    contents = json.dumps(advisory).encode()
    member = tarfile.TarInfo(f'snapshot/advisories/{review_status}/2024/advisory.json')
    member.size = len(contents)
    archive.addfile(member, io.BytesIO(contents))


def training_fixture(support, denominator):
    identity = ('ghsa', 'PyPI', 'example')
    triple = ('a', 'example', 'product')
    packages, published, nvd = {}, {}, {}
    for index in range(denominator):
        cve = f'CVE-2023-{index + 2000}'
        packages[cve] = {identity}
        published[cve] = MAPPING_CUTOFF - 1
        nvd[cve] = {triple} if index < support else {('h', 'other', str(index))}
    return identity, triple, packages, published, nvd
