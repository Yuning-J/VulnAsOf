"""Hand-built text histories with publication-day and source-sharing boundaries."""
import csv
import gzip
import json

from vulnasof.signals.build import build_release
from vulnasof.signals.files import sha256_file
from vulnasof.sources.text import parse_text_details
from support.builders import raw_release


def text_change(day, action, old=None, new=None, kind='Description', name='CVE Modified', identifier='CVE-2024-0001', source='cna@example.org', hour=0):
    detail = {'type': kind, 'action': action}
    if old is not None:
        detail['oldValue'] = old
    if new is not None:
        detail['newValue'] = new
    return {'cveId': identifier, 'created': f'2024-01-{day:02d}T{hour:02d}:00:00',
            'cveChangeId': f'{identifier}-{day}-{hour}-{kind}-{source}', 'eventName': name,
            'sourceIdentifier': source, 'details': [detail]}


def normalized_event(change):
    return {'created': change['created'], 'change_id': change['cveChangeId'],
            'event_name': change['eventName'], 'details': parse_text_details(change)}


def text_release(root):
    raw_release(root)
    snapshot = root / 'snapshot.jsonl'
    records = []
    with snapshot.open() as snapshot_file:
        for line in snapshot_file:
            records.append(json.loads(line))
    for record, text in zip(records, ('gamma', 'again', 'snapshot', 'final')):
        record['descriptions'] = [{'lang': 'en', 'value': text}, {'lang': 'es', 'value': 'ignorar'}]
        record['cwe_ids'] = []
    records[0]['cwe_ids'] = ['CWE-79']
    records[3]['published'] = '2024-01-01'
    with snapshot.open('w') as snapshot_file:
        for record in records:
            snapshot_file.write(json.dumps(record) + '\n')
    changes = [text_change(1, 'Added', new='alpha', name='New CVE Received'),
               text_change(2, 'Changed', old='alpha', new='beta'),
               text_change(3, 'Changed', old='beta', new='gamma'),
               text_change(2, 'Added', new='CWE-79', kind='CWE'),
               text_change(3, 'Added', new='NIST CWE-79', kind='CWE', source='nvd@nist.gov'),
               text_change(2, 'Removed', old='first', identifier='CVE-2024-0002'),
               text_change(4, 'Added', new='again', identifier='CVE-2024-0002'),
               text_change(3, 'Changed', old='earlier', new='wrong', identifier='CVE-2024-0004')]
    wrappers = []
    for change in changes:
        wrappers.append({'change': change})
    page = {'totalResults': len(changes), 'startIndex': 0, 'resultsPerPage': len(changes), 'cveChanges': wrappers}
    history = root / 'history'
    with gzip.open(history / '2024-01-01_0.json.gz', 'wt') as history_file:
        json.dump(page, history_file)
    provenance = root / 'provenance.tsv'
    with provenance.open('w', newline='') as provenance_file:
        writer = csv.writer(provenance_file, delimiter='\t')
        writer.writerow(['file', 'sha256', 'bytes'])
        for directory in (history, root / 'epss'):
            for path in directory.glob('*.gz'):
                writer.writerow([str(path.relative_to(root)), sha256_file(path), path.stat().st_size])
    release = root / 'text_release'
    digest = build_release(release, snapshot, history, root / 'epss', root / 'kev.csv', root / 'reports.db',
                           root / 'patches.csv', provenance, 738886, 738889, 738886, 738889, [738887])
    return release, digest
