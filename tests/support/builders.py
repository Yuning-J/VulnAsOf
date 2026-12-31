"""Small, local raw inputs with hand-checkable dated facts."""
import csv
import gzip
import json
from pathlib import Path
import sqlite3

import numpy as np

from vulnasof.signals.build import build_release
from vulnasof.signals.decision_view import DecisionView
from vulnasof.signals.files import sha256_file


def sample_vector():
    return 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'


def write_epss(path, header, scores):
    with gzip.open(path, 'wt') as score_file:
        score_file.write(header + '\n')
        for identifier, score in scores:
            suffix = ',0.5' if 'percentile' in header else ''
            score_file.write(f'{identifier},{score}{suffix}\n')


def raw_release(root, first_day=738886, second_listing_date='2024-01-01', all_publish_next_day=False,
                omit_epss_on_day_three=False):
    root = Path(root)
    history = root / 'history'
    epss = root / 'epss'
    history.mkdir()
    epss.mkdir()
    snapshot = root / 'snapshot.jsonl'
    records = []
    for identifier, offset in (('CVE-2024-0001', 0), ('CVE-2024-0002', 0), ('CVE-2024-0003', 1), ('CVE-2024-0004', 3)):
        publication_offset = 1 if all_publish_next_day else offset
        records.append({'cve_id': identifier, 'published': '2024-01-0' + str(publication_offset + 1),
                        'cvss': [{'version': '3.1', 'vector_string': sample_vector(), 'base_score': 9.8, 'scorer': 'cna@example.org'}],
                        'ssvc': []})
    records[0]['ssvc'] = [{'role': 'CISA Coordinator', 'assessed_at': '2024-01-03',
                           'decision_points': {'exploitation': 'active', 'automatable': 'yes', 'technical_impact': 'total'}}]
    with snapshot.open('w') as snapshot_file:
        for record in records:
            snapshot_file.write(json.dumps(record) + '\n')
    page = {'totalResults': 1, 'startIndex': 0, 'resultsPerPage': 1, 'cveChanges': [{'change': {
        'cveId': 'CVE-2024-0001', 'created': '2024-01-03T00:00:00', 'cveChangeId': 'a',
        'eventName': 'CVE Modified', 'sourceIdentifier': 'cna@example.org', 'details': [
            {'type': 'CVSS V3.1', 'action': 'Added', 'newValue': sample_vector()}]}}]}
    with gzip.open(history / '2024-01-01_0.json.gz', 'wt') as history_file:
        json.dump(page, history_file)
    for day in (1, 3, 4):
        scores = [('CVE-2024-0001', 0.9), ('CVE-2024-0002', 0.1), ('CVE-2024-0003', 0.2)]
        if day == 3 and omit_epss_on_day_three:
            scores.pop(0)
        write_epss(epss / f'epss_scores-2024-01-0{day}.csv.gz', 'cve,epss', scores)
    kev = root / 'kev.csv'
    kev.write_text('cveID,dateAdded\nCVE-2024-0001,2024-01-03\nCVE-2024-0002,' + second_listing_date + '\n')
    reports = root / 'reports.db'
    connection = sqlite3.connect(reports)
    connection.execute('CREATE TABLE exploits(id TEXT, timeStamp TEXT, source TEXT, type TEXT)')
    connection.execute("INSERT INTO exploits VALUES ('CVE-2024-0001','2024-01-02T23:00:00Z','researcher','exploitation')")
    connection.commit()
    connection.close()
    patches = root / 'patches.csv'
    patches.write_text('CVE,Date Patched\nCVE-2024-0001,2024-01-02\n')
    provenance = root / 'provenance.tsv'
    with provenance.open('w', newline='') as provenance_file:
        writer = csv.writer(provenance_file, delimiter='\t')
        writer.writerow(['file', 'sha256', 'bytes'])
        for directory in (history, epss):
            for path in directory.glob('*.gz'):
                writer.writerow([str(path.relative_to(root)), sha256_file(path), path.stat().st_size])
    release = root / 'release'
    digest = build_release(release, snapshot, history, epss, kev, reports, patches, provenance,
                           first_day, first_day + 3, first_day, first_day + 3, [first_day + 1])
    return release, digest


def decision_view(day=10):
    return DecisionView(day, np.arange(4), np.array(['CVE-2024-0002', 'CVE-2024-0001', 'CVE-2024-0003', 'CVE-2024-0004']),
                        np.array([7, 7, 6, 10]), np.array([1, 0, 2, 3]),
                        np.array([[-1, 90, -1, 90], [-1, 90, -1, 90], [-1, 95, -1, 95], [-1, 89, -1, 89]]),
                        np.array([0.2, 0.2, 0.9, -1]), np.array([0.2, 0.2, 0.9, -1]),
                        np.array([0, 0, 0, 0]), np.array([False, False, False, True]), 'not-stated')


def history_event(day, action, old=None, new=None, name='CVE Modified'):
    return {'created': f'2024-01-{day:02d}T00:00:00', 'event_name': name,
            'details': [{'action': action, 'old': old, 'new': new, 'bad': False}]}
