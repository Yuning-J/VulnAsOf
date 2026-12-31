"""A small prospective archive with a delayed NIST score and fifty labels."""
import csv
from datetime import date
import gzip
import json
from pathlib import Path

from vulnasof.prospective.freeze import (code_fingerprints, current_commit, environment_versions, frozen_contrasts,
                                       frozen_parameters, frozen_policies)
from vulnasof.signals.files import sha256_file, write_json
from support.builders import sample_vector, write_epss
from support.feed_builders import feed_cve, write_feeds


def freeze_record(repository, protocol, freeze_day='2023-12-31'):
    sources = {}
    for name in ('nvd-feeds', 'nvd-history', 'epss', 'kev'):
        sources[name] = {'url': 'https://example.test/' + name,
                         'fetch_command': 'python -m experiments.fetch_inputs --latest-allowed-day RETRIEVAL_DAY'}
    return {'freeze_day': freeze_day, 'freeze_time_utc': freeze_day + 'T23:59:59Z',
            'first_enrolment_day': str(date.fromordinal(date.fromisoformat(freeze_day).toordinal() + 1)),
            'code_commit': current_commit(repository), 'code_sha256': code_fingerprints(repository),
            'versions': environment_versions(), 'parameters': frozen_parameters(), 'policies': frozen_policies(),
            'contrasts': frozen_contrasts(), 'protocol_sha256': sha256_file(protocol), 'input_sources': sources}


def prospective_archive(root, repository, protocol):
    first_day = date(2024, 1, 1).toordinal()
    start = date(2021, 4, 14).toordinal()
    warmup = first_day - 56
    end = first_day + 120
    history = root / 'nvd_history'
    epss = root / 'epss_daily'
    history.mkdir()
    epss.mkdir()
    cves = []
    scores = []
    for offset in range(177):
        for arrival in range(8):
            identifier = f'CVE-2024-{1000 + offset * 8 + arrival}'
            cves.append(feed_cve(identifier, str(date.fromordinal(warmup + offset))))
            scores.append((identifier, 0.1))
    for position in range(160):
        identifier = f'CVE-2021-{1000 + position}'
        cves.append(feed_cve(identifier, str(date.fromordinal(start))))
        scores.append((identifier, 1.0))
    changes = []
    listings = []
    for position in range(50):
        identifier = f'CVE-2024-{3000 + position}'
        cve = feed_cve(identifier)
        cve['metrics']['cvssMetricV31'][0]['source'] = 'nvd@nist.gov'
        cves.append(cve)
        scores.append((identifier, 0.9))
        listings.append(identifier + ',2024-01-11')
        changes.append({'change': {'cveId': identifier, 'created': '2024-01-21T00:00:00',
                                  'cveChangeId': str(position), 'eventName': 'CVE Modified',
                                  'sourceIdentifier': 'nvd@nist.gov',
                                  'details': [{'type': 'CVSS V3.1', 'action': 'Added', 'newValue': sample_vector()}]}})
    write_feeds(root / 'feeds', cves, generated=str(date.fromordinal(end + 1)) + 'T03:00:00')
    with gzip.open(history / '2024-01-01_0.json.gz', 'wt') as history_file:
        json.dump({'totalResults': len(changes), 'startIndex': 0, 'resultsPerPage': len(changes),
                   'cveChanges': changes}, history_file)
    for day in range(start, end + 1):
        day_scores = scores[:-1] if day == first_day + 1 else scores
        write_epss(epss / f'epss_scores-{date.fromordinal(day)}.csv.gz', 'cve,epss', day_scores)
    kev = root / 'kev.csv'
    kev.write_text('cveID,dateAdded\n' + '\n'.join(listings) + '\n')
    provenance = root / 'provenance.tsv'
    with provenance.open('w', newline='') as provenance_file:
        writer = csv.writer(provenance_file, delimiter='\t')
        writer.writerow(['file', 'sha256', 'bytes'])
        for directory in (history, epss):
            for path in sorted(directory.glob('*.gz')):
                writer.writerow([str(path.relative_to(root)), sha256_file(path), path.stat().st_size])
    record = freeze_record(repository, protocol)
    write_json(root / 'freeze.json', record)
    return record, end
