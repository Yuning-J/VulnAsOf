"""Build the replay's minimal snapshot from provenance-verified NVD 2.0 feeds."""
import csv
from datetime import datetime, timezone
import gzip
import hashlib
import json
import re
import sqlite3

from vulnasof.asof.vectors import base_score, normalize_vector
from vulnasof.signals.files import sha256_file
from vulnasof.sources.validation import cve_identifier, utc_day


def timestamp(value):
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def feed_paths(directory):
    paths = []
    modified = None
    for path in sorted(directory.glob('nvdcve-2.0-*.json.gz')):
        if re.fullmatch(r'nvdcve-2\.0-\d{4}\.json\.gz', path.name):
            paths.append(path)
        elif path.name == 'nvdcve-2.0-modified.json.gz':
            modified = path
    if not paths or modified is None:
        raise ValueError('Snapshot requires NVD year feeds and the modified feed')
    paths.append(modified)
    return paths


def feed_provenance(directory):
    archive_directory = directory
    if directory.parent.name == 'nvd_feeds':
        archive_directory = directory.parent.parent
    entries = {}
    with (archive_directory / 'provenance.tsv').open(newline='', encoding='utf-8') as provenance_file:
        for entry in csv.DictReader(provenance_file, delimiter='\t'):
            path = archive_directory / entry['file']
            if path.parent.resolve() != directory.resolve():
                continue
            if path.name in entries:
                raise ValueError(f'Duplicate feed provenance: {entry["file"]}')
            entries[path.name] = entry
    return entries


def feed_provenance_path(directory):
    return directory.parent.parent / 'provenance.tsv' if directory.parent.name == 'nvd_feeds' else directory / 'provenance.tsv'


def read_feed(path, entry):
    """Verify compressed and, when supplied, expanded hashes before parsing JSON."""
    content = path.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    expected = entry.get('file_sha256', entry.get('sha256'))
    if digest != expected or len(content) != int(entry['bytes']):
        raise ValueError(f'NVD feed differs from provenance: {path.name}')
    expanded = gzip.decompress(content)
    if entry.get('payload_sha256') and hashlib.sha256(expanded).hexdigest() != entry['payload_sha256']:
        raise ValueError(f'NVD feed payload differs from provenance: {path.name}')
    return parse_feed(expanded), digest


def parse_feed(expanded):
    """Validate a complete NVD 2.0 feed before it enters the snapshot archive."""
    page = json.loads(expanded)
    if page['version'] != '2.0' or not isinstance(page['vulnerabilities'], list):
        raise ValueError('Unexpected NVD feed format')
    if len(page['vulnerabilities']) != page['totalResults']:
        raise ValueError('Incomplete NVD feed')
    timestamp(page['timestamp'])
    return page


def parse_feed_assessment(metric):
    assessment = metric['ssvcData']
    names = {'exploitation': 'exploitation', 'automatable': 'automatable', 'technicalimpact': 'technical_impact'}
    choices = {'exploitation': ('none', 'poc', 'active'), 'automatable': ('yes', 'no'), 'technical_impact': ('partial', 'total')}
    points = {}
    for option in assessment.get('options', []):
        for name, value in option.items():
            field = names.get(name.casefold())
            if field is None:
                continue
            if field in points or not isinstance(value, str) or value.casefold() not in choices[field]:
                raise ValueError(f'Malformed SSVC decision point: {name}')
            points[field] = value.casefold()
    assessed_at = assessment.get('timestamp')
    if assessed_at is not None:
        assessed_at = timestamp(assessed_at).isoformat().replace('+00:00', 'Z')
    return {'source': metric['source'], 'role': assessment.get('role'), 'version': assessment.get('version'),
            'assessed_at': assessed_at, 'decision_points': points}


def normalize_cve(cve, dropped_assessments):
    """Keep only release-consumed fields, retaining rejected records and exact text."""
    identifier = cve_identifier(cve['id'])
    published = timestamp(cve['published']).isoformat().replace('+00:00', 'Z')
    modified = timestamp(cve['lastModified']).isoformat().replace('+00:00', 'Z')
    status = cve['vulnStatus']
    if not isinstance(status, str):
        raise ValueError(f'Invalid NVD status: {identifier}')
    descriptions = []
    for description in cve.get('descriptions', []):
        if description['lang'] == 'en':
            if not isinstance(description['value'], str) or not description['value']:
                raise ValueError(f'Invalid English description: {identifier}')
            descriptions.append({'lang': 'en', 'source': cve.get('sourceIdentifier') or 'NVD', 'value': description['value']})
    cwes = []
    for weakness in cve.get('weaknesses', []):
        for description in weakness.get('description', []):
            identifier_text = description['value'].upper()
            if re.fullmatch(r'CWE-\d+', identifier_text) and identifier_text not in cwes:
                cwes.append(identifier_text)
    metrics = cve.get('metrics', {})
    vectors = []
    for key, default_version in (('cvssMetricV40', '4.0'), ('cvssMetricV31', '3.1'), ('cvssMetricV30', '3.0'), ('cvssMetricV2', '2.0')):
        for metric in metrics.get(key, []):
            cvss = metric['cvssData']
            vector = cvss['vectorString']
            version = cvss.get('version') or default_version
            if vector.startswith('CVSS:3.1/'):
                version = '3.1'
            elif vector.startswith('CVSS:3.0/'):
                version = '3.0'
            score = cvss['baseScore']
            if isinstance(score, bool) or not isinstance(score, (int, float)) or base_score(version, normalize_vector(version, vector)) != round(score * 10):
                raise ValueError(f'Feed vector/score disagreement: {identifier}')
            vectors.append({'version': version, 'vector_string': vector, 'base_score': float(score), 'scorer': metric['source']})
    assessments = []
    for metric in metrics.get('ssvcV203', []):
        try:
            assessment = parse_feed_assessment(metric)
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            dropped_assessments.append([identifier, str(error)])
            continue
        assessments.append(assessment)
    return {'cve_id': identifier, 'published': published, 'last_modified': modified, 'nvd_status': status,
            'descriptions': descriptions, 'cwe_ids': cwes, 'cvss': vectors, 'ssvc': assessments}


def build_snapshot(feed_directory, snapshot_path, database_path):
    """Write a deduplicated, CVE-ordered snapshot and return feed/time provenance.

    The newest lastModified wins. The modified feed is processed last and resolves
    equal timestamps. Its generation time dates the refreshed collection; older
    year feeds retain their individual generation times in the manifest.
    """
    entries = feed_provenance(feed_directory)
    connection = sqlite3.connect(database_path)
    connection.execute('CREATE TABLE records (cve_id TEXT PRIMARY KEY, modified REAL, record TEXT)')
    sources = []
    dropped_assessments = []
    modified_timestamp = None
    for path in feed_paths(feed_directory):
        if path.name not in entries:
            raise ValueError(f'NVD feed has no provenance: {path.name}')
        entry = entries[path.name]
        page, digest = read_feed(path, entry)
        generated = timestamp(page['timestamp'])
        sources.append({'file': str(path), 'sha256': digest, 'generated_at': generated.isoformat(),
                        'url': entry['url'], 'retrieved_at': entry['retrieved_at']})
        if path.name == 'nvdcve-2.0-modified.json.gz':
            modified_timestamp = generated
        for wrapper in page['vulnerabilities']:
            record = normalize_cve(wrapper['cve'], dropped_assessments)
            connection.execute('INSERT INTO records VALUES (?,?,?) ON CONFLICT(cve_id) DO UPDATE SET modified=excluded.modified, record=excluded.record WHERE excluded.modified >= records.modified',
                               (record['cve_id'], timestamp(record['last_modified']).timestamp(), json.dumps(record)))
        connection.commit()
        print(f'Feed {path.name}', flush=True)
    if any(timestamp(source['generated_at']) > modified_timestamp for source in sources):
        raise ValueError('Modified feed predates a year feed')
    with snapshot_path.open('w') as snapshot_file:
        for record, in connection.execute('SELECT record FROM records ORDER BY cve_id'):
            snapshot_file.write(record + '\n')
    connection.close()
    return {'feeds': sources, 'feed_provenance_sha256': sha256_file(feed_provenance_path(feed_directory)),
            'last_complete_day': modified_timestamp.date().toordinal() - 1,
            'snapshot_day': modified_timestamp.date().toordinal(),
            'dropped_ssvc_assessments': dropped_assessments}
