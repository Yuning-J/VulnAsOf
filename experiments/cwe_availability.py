"""CWE visibility on the publication and KEV listing days, with mapping usage and source.

Mapping usage comes from the CWE catalogue's Mapping_Notes: an identifier whose
usage is Allowed or Allowed-with-Review is specific; Discouraged and Prohibited
identifiers (abstract classes, categories, views, deprecated entries) are broad.
The source of a publication-day CWE is the source of the last NVD history event
that added it on or before that day; an identifier with no such event is
unattributed (history before 2021-04-01, or a missing origin event).
"""
import argparse
import datetime
import gzip
import json
import xml.etree.ElementTree as ElementTree
from pathlib import Path

import numpy as np

from experiments.check_products import point_groups
from vulnasof.signals.files import sha256_file, write_csv, write_json
from vulnasof.sources.text import parse_text_details
from vulnasof.sources.validation import cve_identifier, utc_day

YEARS = (2021, 2022, 2023, 2024, 2025, 2026)
SPECIFIC_USAGES = ('Allowed', 'Allowed-with-Review')
NIST = 'nvd@nist.gov'
CISA_ADP = '134c704f-9b21-4f2e-91b3-4a467353bcc0'


def read_usages(catalogue_path):
    """Map 'CWE-N' to its Mapping_Notes usage for weaknesses, categories and views."""
    usages = {}
    for _, element in ElementTree.iterparse(catalogue_path):
        tag = element.tag.rsplit('}', 1)[-1]
        if tag not in ('Weakness', 'Category', 'View'):
            continue
        for child in element.iter():
            if child.tag.rsplit('}', 1)[-1] == 'Usage':
                usages['CWE-' + element.get('ID')] = child.text.strip()
        element.clear()
    return usages


def specificity(identifiers, usages):
    """Return 'none', 'broad' or 'specific' for a known CWE list."""
    if not identifiers:
        return 'none'
    if any(usages.get(identifier) in SPECIFIC_USAGES for identifier in identifiers):
        return 'specific'
    return 'broad'


def state_on(points, day):
    """Return the CWE list on a day, or None when it is unknown."""
    state = None
    for point_day, value in points:
        if point_day > day:
            break
        state = value
    return state


def source_class(source):
    if source == NIST:
        return 'nist'
    if source == CISA_ADP:
        return 'adp'
    if source == 'unattributed':
        return 'unattributed'
    return 'cna'


def attribute_sources(events, identifiers, day):
    """Return the set of source classes behind the identifiers visible on a day.

    Events are (created, details) pairs in chronological order; details are the
    normalized text details of one NVD history change.
    """
    sources = {}
    for created, details in events:
        if utc_day(created) > day:
            break
        for detail in details:
            if detail['kind'] != 'CWE' or detail['bad']:
                continue
            if detail['action'] in ('Removed', 'Changed') and detail['old'] is not None:
                for identifier in detail['old']:
                    sources.pop(identifier, None)
            if detail['action'] in ('Added', 'Changed') and detail['new'] is not None:
                for identifier in detail['new']:
                    sources[identifier] = detail['new_source']
    classes = set()
    for identifier in identifiers:
        classes.add(source_class(sources.get(identifier, 'unattributed')))
    return classes


def read_cwe_events(history_directory, identifiers):
    """Collect CWE history events for the given CVE identifiers, oldest first."""
    events = {}
    for path in sorted(history_directory.glob('*.json.gz')):
        with gzip.open(path, 'rt') as history_file:
            page = json.load(history_file)
        for wrapper in page['cveChanges']:
            change = wrapper['change']
            identifier = cve_identifier(change['cveId'])
            if identifier not in identifiers:
                continue
            details = parse_text_details(change)
            cwe_details = []
            for detail in details:
                if detail['kind'] == 'CWE':
                    cwe_details.append(detail)
            if cwe_details:
                events.setdefault(identifier, []).append((change['created'], change['cveChangeId'], cwe_details))
    ordered = {}
    for identifier, cve_events in events.items():
        cve_events.sort()
        ordered[identifier] = []
        for created, _, details in cve_events:
            ordered[identifier].append((created, details))
    return ordered


def empty_counts(cohort, year):
    counts = {'cohort': cohort, 'year': year, 'cves': 0}
    for moment in ('publication', 'listing'):
        for state in ('unknown', 'none', 'broad', 'specific'):
            counts[f'{moment}_{state}'] = 0
    for name in ('publication_changed_later', 'publication_source_cna', 'publication_source_nist',
                 'publication_source_adp', 'publication_source_unattributed'):
        counts[name] = 0
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('release', type=Path)
    parser.add_argument('catalogue', type=Path, help='CWE catalogue XML')
    parser.add_argument('history', type=Path, help='directory of NVD cvehistory pages')
    parser.add_argument('destination', type=Path)
    arguments = parser.parse_args()
    arguments.destination.mkdir(parents=True, exist_ok=False)
    usages = read_usages(arguments.catalogue)
    with np.load(arguments.release / 'catalog.npz', allow_pickle=False) as catalog:
        published = catalog['published']
        identifiers = catalog['identifiers']
    listed = np.load(arguments.release / 'kev.npy', allow_pickle=False)
    kev_identifiers = set()
    for column in np.flatnonzero(listed > 0):
        kev_identifiers.add(str(identifiers[column]))
    events = read_cwe_events(arguments.history, kev_identifiers)
    table = {}
    for cohort in ('all', 'kev'):
        for year in YEARS:
            table[(cohort, year)] = empty_counts(cohort, year)
    for column, points in point_groups(arguments.release / 'cwes.jsonl'):
        published_day = int(published[column])
        year = datetime.date.fromordinal(published_day).year
        if year not in YEARS:
            continue
        cohorts = ['all']
        if listed[column] > 0:
            cohorts.append('kev')
        at_publication = state_on(points, published_day)
        final = points[-1][1]
        for cohort in cohorts:
            counts = table[(cohort, year)]
            counts['cves'] += 1
            if at_publication is None:
                counts['publication_unknown'] += 1
            else:
                counts['publication_' + specificity(at_publication, usages)] += 1
                if at_publication and final is not None and final != at_publication:
                    counts['publication_changed_later'] += 1
            if cohort != 'kev':
                continue
            at_listing = state_on(points, max(int(listed[column]), published_day))
            if at_listing is None:
                counts['listing_unknown'] += 1
            else:
                counts['listing_' + specificity(at_listing, usages)] += 1
            if at_publication:
                cve_events = events.get(str(identifiers[column]), [])
                for source in attribute_sources(cve_events, at_publication, published_day):
                    counts['publication_source_' + source] += 1
    rows = []
    for counts in table.values():
        rows.append(list(counts.values()))
    headers = list(next(iter(table.values())).keys())
    write_csv(arguments.destination / 'cwe_availability.csv', headers, rows)
    write_json(arguments.destination / 'summary.json', {
        'release_manifest_sha256': sha256_file(arguments.release / 'manifest.json'),
        'catalogue_sha256': sha256_file(arguments.catalogue),
        'usage_counts': usage_counts(usages),
        'rows': list(table.values())})


def usage_counts(usages):
    counts = {}
    for usage in usages.values():
        counts[usage] = counts.get(usage, 0) + 1
    return counts


if __name__ == '__main__':
    main()
