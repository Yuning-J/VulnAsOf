"""Offline CVRF exploitation labels, with explicit and inferred dating separated."""
from collections import Counter
import csv
from html import unescape
import json
import re

from vulnasof.signals.files import sha256_file
from vulnasof.sources.validation import utc_day


def plain_description(revision):
    return ' '.join(unescape(re.sub('<[^>]+>', ' ', revision['Description']['Value'])).split())


def dates_exploited_yes(description):
    return bool(re.search(r'\bexploited\b.{0,100}?\bto\s+yes\b', description, re.I))


def mentions_status_change(description):
    return bool(re.search(r'\b(?:exploited|exploit status|active attack)\b', description, re.I))


def parse_vulnerability(vulnerability):
    exploited = any(threat['Type'] == 1 and re.search(r'\bExploited\s*:\s*Yes\b', threat['Description']['Value'], re.I)
                    for threat in vulnerability.get('Threats', []))
    revisions = []
    explicit_days = []
    status_changes = []
    review = []
    for revision in vulnerability['RevisionHistory']:
        description = plain_description(revision)
        day = utc_day(revision['Date'])
        revisions.append(day)
        if dates_exploited_yes(description):
            explicit_days.append(day)
        elif 'exploit' in description.lower() or 'active attack' in description.lower():
            review.append({'day': day, 'description': description})
        if mentions_status_change(description):
            status_changes.append(day)
    if not revisions:
        raise ValueError('CVRF vulnerability has no initial revision')
    if not exploited:
        return {'exploited': False, 'day': None, 'rule': 'not_exploited', 'review': review}
    if explicit_days:
        return {'exploited': True, 'day': min(explicit_days), 'rule': 'revision_to_yes', 'review': review}
    if status_changes:
        return {'exploited': True, 'day': None, 'rule': 'unresolved_status_change', 'review': review}
    # These CVRF documents generally leave ReleaseDate unspecified (year 0001).
    # The vulnerability's first revision, rather than the month's document date,
    # is the available initial-release date.
    initial = min(revisions)
    if vulnerability.get('ReleaseDateSpecified'):
        initial = min(initial, utc_day(vulnerability['ReleaseDate']))
    return {'exploited': True, 'day': initial, 'rule': 'inferred_initial', 'review': review}


def read_msrc(directory):
    with (directory / 'provenance.tsv').open() as handle:
        provenance = list(csv.DictReader(handle, delimiter='\t'))
    files = {}
    for entry in provenance:
        path = directory / entry['file']
        if path.resolve().parent not in (directory.resolve(), (directory / 'documents').resolve()):
            raise ValueError('MSRC provenance path escapes source directory')
        if sha256_file(path) != entry['sha256'] or path.stat().st_size != int(entry['bytes']):
            raise ValueError('MSRC provenance mismatch: ' + str(path))
        files[entry['file']] = entry['sha256']
    documents = sorted((directory / 'documents').glob('*.json'))
    if len(documents) != 70:
        raise ValueError('Expected 70 monthly CVRF documents')
    observations = []
    for path in documents:
        if 'documents/' + path.name not in files:
            raise ValueError('Unpinned MSRC document')
        document = json.loads(path.read_text())
        for vulnerability in document['Vulnerability']:
            observation = parse_vulnerability(vulnerability)
            observation.update(cve=vulnerability['CVE'], document=path.name)
            observations.append(observation)
    counts = Counter()
    for observation in observations:
        counts[observation['rule']] += 1
    return observations, {'directory': str(directory), 'documents': len(documents),
                          'provenance_sha256': sha256_file(directory / 'provenance.tsv'),
                          'files': files, 'observation_rules': dict(counts)}
