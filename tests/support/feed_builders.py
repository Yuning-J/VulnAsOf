"""Small public feeds with auditable received and rejection histories."""
import csv
import gzip
import json

from vulnasof.signals.files import sha256_file
from support.builders import raw_release, sample_vector
from support.text_builders import text_change


def feed_cve(identifier='CVE-2024-0001', published='2024-01-01', status='Analyzed', text='public description'):
    metrics = {}
    if status != 'Rejected':
        metrics['cvssMetricV31'] = [{'source': 'cna@example.org', 'type': 'Primary', 'cvssData': {
            'version': '3.1', 'vectorString': sample_vector(), 'baseScore': 9.8}}]
    return {'id': identifier, 'published': published, 'lastModified': '2024-01-04T00:00:00',
            'vulnStatus': status, 'sourceIdentifier': 'cna@example.org', 'descriptions': [{'lang': 'en', 'value': text}],
            'metrics': metrics, 'weaknesses': []}


def feed_bytes(cves, generated='2024-01-05T03:00:00'):
    vulnerabilities = []
    for cve in cves:
        vulnerabilities.append({'cve': cve})
    return gzip.compress(json.dumps({'version': '2.0', 'timestamp': generated, 'totalResults': len(cves),
                                     'vulnerabilities': vulnerabilities}).encode())


def write_feeds(directory, cves, modified=(), generated='2024-01-05T03:00:00'):
    directory.mkdir()
    for name, records in (('nvdcve-2.0-2024.json.gz', cves), ('nvdcve-2.0-modified.json.gz', modified)):
        (directory / name).write_bytes(feed_bytes(records, generated))
    with (directory / 'provenance.tsv').open('w', newline='') as provenance_file:
        writer = csv.writer(provenance_file, delimiter='\t')
        writer.writerow(['file', 'url', 'retrieved_at', 'sha256', 'bytes'])
        for path in sorted(directory.glob('*.gz')):
            writer.writerow([path.name, 'https://nvd.nist.gov/feeds/json/cve/2.0/' + path.name,
                             '2024-01-05T12:00:00+00:00', sha256_file(path), path.stat().st_size])


def rejected_inputs(root, cycles=False):
    raw_release(root)
    cves = []
    for identifier, published in (('CVE-2024-0001', '2024-01-01'), ('CVE-2024-0002', '2024-01-01'),
                                  ('CVE-2024-0003', '2024-01-02'), ('CVE-2024-0004', '2024-01-04')):
        cves.append(feed_cve(identifier, published))
    for suffix in ('0005', '0006', '0007'):
        cves.append(feed_cve('CVE-2024-' + suffix, status='Rejected', text='Rejected reason: withdrawn'))
    write_feeds(root / 'feeds', cves)
    changes = [text_change(1, 'Added', new='public five', name='New CVE Received', identifier='CVE-2024-0005'),
               text_change(3, 'Changed', old='public five', new='Rejected reason: withdrawn', identifier='CVE-2024-0005'),
               text_change(3, 'Added', name='CVE Rejected', identifier='CVE-2024-0005'),
               text_change(1, 'Added', new='Rejected reason: withdrawn', name='New CVE Received', identifier='CVE-2024-0006')]
    changes[2]['details'] = []
    if cycles:
        changes[1]['created'] = '2024-01-04T00:00:00'
        changes[2]['created'] = '2024-01-04T00:00:00'
        for day, event_name in ((2, 'CVE Rejected'), (3, 'CVE Unrejected')):
            event = text_change(day, 'Added', name=event_name, identifier='CVE-2024-0005')
            event['details'] = []
            changes.append(event)
    wrappers = []
    for position, change in enumerate(changes):
        change['cveChangeId'] += f'-{position}'
        wrappers.append({'change': change})
    with gzip.open(root / 'history/2024-01-01_0.json.gz', 'wt') as history_file:
        json.dump({'totalResults': len(changes), 'startIndex': 0, 'resultsPerPage': len(changes), 'cveChanges': wrappers}, history_file)
    with gzip.open(root / 'epss/epss_scores-2024-01-03.csv.gz', 'at') as epss_file:
        epss_file.write('CVE-2024-0005,0.99\n')
    with (root / 'kev.csv').open('a') as kev_file:
        kev_file.write('CVE-2024-0005,2024-01-03\n')
    with (root / 'provenance.tsv').open('w', newline='') as provenance_file:
        writer = csv.writer(provenance_file, delimiter='\t')
        writer.writerow(['file', 'sha256', 'bytes'])
        for directory in (root / 'history', root / 'epss'):
            for path in directory.glob('*.gz'):
                writer.writerow([str(path.relative_to(root)), sha256_file(path), path.stat().st_size])
