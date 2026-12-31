"""Rebuild both independent 2024 KEV product targets without the primary builders."""
import argparse
import calendar
import csv
import json
import re
import tarfile
from collections import defaultdict
from datetime import date
from pathlib import Path


ROOT = Path('inputs/raw')
OUTPUT = Path('results/matching_truth')
STAGE2 = Path('results/stage2')
YEAR_START = date(2024, 1, 1).toordinal()
YEAR_END = date(2025, 1, 1).toordinal()


def load_cohorts(path):
    earlier, targets = set(), set()
    with path.open() as handle:
        for line in handle:
            _, cve, published, _, _, _, _, kev, _ = json.loads(line)
            if published < YEAR_START:
                earlier.add(cve)
            elif published < YEAR_END and kev:
                targets.add(cve)
    return earlier, targets


def document_month(path):
    year, month = path.stem.split('-')
    return int(year), list(calendar.month_abbr).index(month)


def microsoft_products(directory, targets):
    projected = {}
    for path in sorted(directory.glob('*.json'), key=document_month, reverse=True):
        document = json.loads(path.read_bytes())
        for vulnerability in reversed(document['Vulnerability']):
            cve = vulnerability['CVE']
            if cve not in targets or cve in projected:
                continue
            affected = set()
            for status in vulnerability.get('ProductStatuses', []):
                if status['Type'] == 3:
                    affected.update(status.get('ProductID', []))
            triples = set()
            for product in document['ProductTree']['FullProductName']:
                criteria = product.get('CPE')
                if product['ProductID'] not in affected or criteria in (None, '', 'null'):
                    continue
                fields = split_cpe(criteria)
                assert fields[:2] == ['cpe', '2.3']
                triples.add((fields[2], fields[3].lower(), fields[4].lower()))
            projected[cve] = (path.stem, triples)
    return projected


def split_cpe(criteria):
    """Tokenize escaped characters intact, stopping after the product field."""
    fields = []
    start = 0
    for token in re.finditer(r'\\.|:', criteria):
        if token.group() == ':':
            fields.append(criteria[start:token.start()])
            if len(fields) == 5:
                return fields
            start = token.end()
    raise ValueError(f'CPE lacks a product field: {criteria!r}')


def package_memberships(root, wanted):
    memberships = defaultdict(set)
    archive_path, = (root / 'ghsa').glob('advisory-database-*.tar.gz')
    with tarfile.open(archive_path, 'r|gz') as archive:
        for entry in archive:
            if '/advisories/github-reviewed/' not in entry.name or not entry.isfile() or not entry.name.endswith('.json'):
                continue
            advisory = json.load(archive.extractfile(entry))
            aliases = wanted.intersection(advisory.get('aliases', []))
            if not aliases:
                continue
            for affected in advisory.get('affected', []):
                package = affected['package']
                memberships['ghsa', package['ecosystem'], package['name']].update(aliases)
    tracker = json.loads((root / 'debian_tracker' / 'debian-security-tracker.json').read_bytes())
    for package, vulnerabilities in tracker.items():
        for cve in wanted.intersection(vulnerabilities):
            releases = vulnerabilities[cve]['releases']
            if not releases or any(release.get('fixed_version') != '0' and release['status'] != 'not-affected'
                                   for release in releases.values()):
                memberships['debian', 'Debian', package].add(cve)
    return memberships


def load_training_truth(path, earlier):
    truth = {}
    with path.open() as handle:
        for line in handle:
            cve, products = json.loads(line)
            if cve in earlier and products:
                truth[cve] = set(map(tuple, products))
    return truth


def rebuild_packages(memberships, earlier_truth, targets):
    projected = defaultdict(set)
    mapped = {}
    training_cves = set()
    for identity, cves in memberships.items():
        overlapping = cves.intersection(earlier_truth)
        training_cves.update(overlapping)
        target_cves = cves & targets
        if not target_cves or not overlapping:
            continue
        possible = set()
        for cve in overlapping:
            possible.update(earlier_truth[cve])
        scores = []
        for triple in possible:
            scores.append((-sum(triple in earlier_truth[cve] for cve in overlapping), triple))
        negated_support, triple = min(scores)
        support = -negated_support
        if support >= 3 and support / len(overlapping) >= 0.8:
            mapped[identity] = (*triple, support, len(overlapping))
            for cve in target_cves:
                projected[cve].add(triple)
    return projected, mapped, training_cves


def verify(output, targets, microsoft, packages, mapping, memberships, training, earlier):
    actual = {}
    with (output / 'independent_truth.jsonl').open() as handle:
        for line in handle:
            cve, month, msrc, package = json.loads(line)
            if cve in targets:
                actual[cve] = (month, set(map(tuple, msrc)), set(map(tuple, package)))
    for cve in sorted(targets):
        month, msrc_products = microsoft.get(cve, ('', set()))
        assert actual.get(cve, ('', set(), set())) == (month, msrc_products, packages[cve]), cve
    checked_mapping = {}
    with (output / 'package_mapping.csv').open(newline='') as handle:
        for row in csv.DictReader(handle):
            identity = (row['source'], row['ecosystem'], row['package'])
            if targets.intersection(memberships.get(identity, ())):
                checked_mapping[identity] = (row['part'], row['vendor'], row['product'],
                                             int(row['support']), int(row['cooccurring_cves']))
    assert mapping == checked_mapping
    saved_training = json.loads((output / 'mapping_check.json').read_text())['training_cves']
    assert set(saved_training) == training and training <= earlier
    return {'2024_kev_cves': len(targets), 'msrc_documents_cover_cves': len(microsoft),
            'msrc_nonempty_cves': sum(bool(triples) for _, triples in microsoft.values()),
            'mapped_package_nonempty_cves': sum(map(bool, packages.values())),
            'mapped_package_identities_checked': len(mapping), 'training_membership_cves_checked': len(training),
            'all_sets_agree_exactly': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root', type=Path, default=ROOT)
    args = parser.parse_args()
    earlier, targets = load_cohorts(STAGE2 / 'records.jsonl')
    earlier_truth = load_training_truth(STAGE2 / 'final_truth.jsonl', earlier)
    microsoft = microsoft_products(args.source_root / 'msrc_cvrf' / 'documents', targets)
    memberships = package_memberships(args.source_root, earlier | targets)
    packages, mapping, training = rebuild_packages(memberships, earlier_truth, targets)
    check = verify(OUTPUT, targets, microsoft, packages, mapping, memberships, training, earlier)
    (OUTPUT / 'independent_check.json').write_text(json.dumps(check, indent=2) + '\n')
    print(check, flush=True)


if __name__ == '__main__':
    main()
