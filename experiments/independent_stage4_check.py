"""Recompute A's Patch Tuesday KEV headline from raw CSVs and CVRF JSON.

No stage-4 or reevaluation modules, release reader, cohort builder or score
lookup are imported. This intentionally repeats the raw cohort/day parsing.
"""
import csv
from datetime import date
import gzip
import hashlib
import json
import re
from pathlib import Path


def verify_raw(path, checksum):
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    if digest.hexdigest() != checksum:
        raise AssertionError('Pinned raw source changed: ' + str(path))


def main():
    root = Path('inputs/raw')
    destination = Path('results/epss/stage4')
    release = Path('results/epss/release')
    raw_sources = json.loads((release / 'raw_sources.json').read_text())
    source_metadata = json.loads((release / 'evidence_sources.json').read_text())
    patches = {}
    for number, name in ((4, 'Apr'), (5, 'May'), (6, 'Jun'), (7, 'Jul')):
        first = date(2024, number, 1)
        patch = date(2024, number, 8 + (1 - first.weekday()) % 7)
        path = root / 'msrc_cvrf/documents' / f'2024-{name}.json'
        verify_raw(path, source_metadata['msrc']['files'][f'documents/2024-{name}.json'])
        document = json.loads(path.read_text())
        for vulnerability in document['Vulnerability']:
            identifier = vulnerability['CVE']
            if re.fullmatch(r'CVE-\d{4}-\d{4,}', identifier) and identifier not in patches:
                patches[identifier] = patch.isoformat()
    # Use raw, release-pinned KEV rather than any new label module.
    kev_path = Path(next(path for path in raw_sources if path.endswith('known_exploited_vulnerabilities.csv')))
    verify_raw(kev_path, raw_sources[str(kev_path)])
    kev = {}
    with kev_path.open() as handle:
        for row in csv.DictReader(handle):
            if row['dateAdded'] <= '2025-08-19' and row['cveID'] in patches:
                kev[row['cveID']] = row['dateAdded']
    scores = {}
    for patch in sorted(set(patches.values())):
        path = root / 'epss_daily' / f'epss_scores-{patch}.csv.gz'
        verify_raw(path, raw_sources[str(path)])
        with gzip.open(path, 'rt') as handle:
            for row in csv.DictReader(line for line in handle if not line.startswith('#')):
                identifier = row['cve']
                if identifier in kev and patches[identifier] == patch:
                    scores[identifier] = float(row['epss'])
    details = []
    for identifier in sorted(kev):
        details.append({'cve': identifier, 'patch_day': patches[identifier], 'epss': scores.get(identifier, -1), 'kev': kev[identifier]})
    primary = json.loads((destination / 'A_microsoft_cves.json').read_text())
    compared = 0
    for row in primary:
        if row['mode'] != 'patch_day' or not row['paper_kev']:
            continue
        identifier = row['cve']
        if identifier not in kev or abs(row['epss'] - scores.get(identifier, -1)) > 5e-8:
            raise AssertionError('Independent raw headline disagrees: ' + identifier)
        if row['decision_day'] != patches[identifier]:
            raise AssertionError('Patch day disagrees')
        compared += 1
    if compared != len(kev):
        raise AssertionError('KEV membership count differs')
    check = {'status': 'PASS', 'verified_raw_files': 9, 'raw_cohort': len(patches), 'kev_count': len(kev), 'compared': compared,
             'low_scored': sum(0 <= row['epss'] < .1 for row in details),
             'unscored': sum(row['epss'] < 0 for row in details), 'cves': details,
             'paper_13_identifiers_available': False,
             'scope': 'Every raw-cohort KEV CVE at the v1 submission upper bound; original 13 identifiers not supplied.'}
    (destination / 'independent_check.json').write_text(json.dumps(check, indent=2) + '\n')
    print(json.dumps(check, indent=2))


if __name__ == '__main__':
    main()
