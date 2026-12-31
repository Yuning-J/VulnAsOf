"""Build product-level targets from the three fixed independent snapshots."""
import csv
import json
import re
import tarfile
from collections import Counter, defaultdict
from datetime import date, datetime
from pathlib import PurePosixPath

from vulnasof.signals.files import sha256_file

MAPPING_CUTOFF = date(2024, 1, 1).toordinal()
CVE_ID = re.compile(r'CVE-\d{4}-\d+')
CPE_ATTRIBUTE = r'(?:\\.|[^:\\])+'
PRODUCT_PREFIX = re.compile(rf'cpe:2\.3:([aoh*-]):({CPE_ATTRIBUTE}):({CPE_ATTRIBUTE}):')


def verified_sources(directory):
    """Return provenance rows after validating all recorded files against their digests."""
    with (directory / 'provenance.tsv').open(newline='') as handle:
        sources = list(csv.DictReader(handle, delimiter='\t'))
    for source in sources:
        path = directory / source['file']
        if path.stat().st_size != int(source['bytes']) or sha256_file(path) != source['sha256']:
            raise ValueError(f'Snapshot differs from provenance: {path}')
    return sources


def read_msrc(paths):
    """Project Known Affected IDs from the latest monthly CVRF document per CVE."""
    facts = {}
    for path in sorted(paths, key=msrc_month):
        document = json.loads(path.read_text())
        products = {}
        for product in document['ProductTree']['FullProductName']:
            products[product['ProductID']] = product
        for vulnerability in document['Vulnerability']:
            cve = vulnerability['CVE']
            if not CVE_ID.fullmatch(cve):
                continue
            affected_ids = set()
            for status in vulnerability.get('ProductStatuses') or ():
                if status['Type'] == 3:
                    affected_ids.update(status.get('ProductID') or ())
            triples, missing = set(), []
            for product_id in sorted(affected_ids):
                product = products[product_id]
                criteria = product.get('CPE')
                if not criteria or criteria == 'null':
                    missing.append((product_id, product['Value']))
                    continue
                prefix = PRODUCT_PREFIX.match(criteria)
                if prefix is None:
                    raise ValueError(f'Invalid CVRF product prefix: {criteria!r}')
                part, vendor, name = prefix.groups()
                triples.add((part, vendor.lower(), name.lower()))
            facts[cve] = (path.stem, frozenset(triples), missing)
    return facts


def msrc_month(path):
    return datetime.strptime(path.stem, '%Y-%b')


def read_ghsa(path):
    """Read package identities only from reviewed advisory members, without extracting files."""
    packages = defaultdict(set)
    with tarfile.open(path, 'r|gz') as archive:
        for member in archive:
            parts = PurePosixPath(member.name).parts
            if (not member.isfile() or len(parts) < 4 or parts[1:3] != ('advisories', 'github-reviewed')
                    or not member.name.endswith('.json')):
                continue
            advisory = json.load(archive.extractfile(member))
            identities = set()
            for affected in advisory.get('affected', ()):
                package = affected['package']
                identities.add(('ghsa', package['ecosystem'], package['name']))
            for alias in advisory.get('aliases', ()):
                if CVE_ID.fullmatch(alias):
                    packages[alias].update(identities)
    return packages


def read_debian(path):
    """Return affected package links and separate all-not-affected links."""
    packages, not_affected = defaultdict(set), defaultdict(set)
    for name, vulnerabilities in json.loads(path.read_text()).items():
        for cve, entry in vulnerabilities.items():
            if not CVE_ID.fullmatch(cve):
                continue
            # Debian denotes an explicitly unaffected release with fixed_version "0".
            releases = entry['releases'].values()
            only_unaffected = all(release['status'] == 'not-affected' or release.get('fixed_version') == '0'
                                  for release in releases)
            destination = not_affected if releases and only_unaffected else packages
            destination[cve].add(('debian', 'Debian', name))
    return packages, not_affected


def learn_mapping(packages, published, nvd):
    """Count distinct training CVEs per package and per package/triple association."""
    denominators = Counter()
    cooccurrences = defaultdict(Counter)
    training_cves = set()
    for cve, identities in packages.items():
        if cve not in published or published[cve] >= MAPPING_CUTOFF or not nvd[cve] or not identities:
            continue
        training_cves.add(cve)
        for identity in identities:
            denominators[identity] += 1
            cooccurrences[identity].update(nvd[cve])
    assert all(published[cve] < MAPPING_CUTOFF for cve in training_cves)
    mapping = {}
    for identity, counts in cooccurrences.items():
        support = max(counts.values())
        denominator = denominators[identity]
        if support < 3 or 5 * support < 4 * denominator:
            continue
        triple = min(product for product, count in counts.items() if count == support)
        mapping[identity] = (triple, support, denominator)
    return mapping, training_cves


def map_packages(packages, mapping):
    """Return the retained CPE vocabulary projection and each unmapped package link."""
    truths, unmapped = {}, {}
    for cve, identities in packages.items():
        triples, gaps = set(), set()
        for identity in identities:
            if identity in mapping:
                triples.add(mapping[identity][0])
            else:
                gaps.add(identity)
        if triples:
            truths[cve] = frozenset(triples)
        if gaps:
            unmapped[cve] = gaps
    return truths, unmapped


def union_truth(nvd, msrc, packages):
    """Combine product sets even when the NVD set is empty."""
    return nvd | msrc | packages
