"""Release digests and serialization helpers."""
import csv
import hashlib
import json

from vulnasof.signals.exploit_code import EXPLOIT_CODE_FILE


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open('rb') as archive_file:
        for chunk in iter_read(archive_file):
            digest.update(chunk)
    return digest.hexdigest()


def iter_read(archive_file):
    while True:
        chunk = archive_file.read(1024 * 1024)
        if not chunk:
            return
        yield chunk


def write_json(path, contents):
    path.write_text(json.dumps(contents, indent=2, allow_nan=False) + '\n')


def write_csv(path, headers, rows):
    with path.open('w', newline='') as table_file:
        writer = csv.writer(table_file)
        writer.writerow(headers)
        writer.writerows(rows)


def write_manifest(directory, first_day, last_day, provenance_path, snapshot_metadata=None):
    digests = {}
    for path in sorted(directory.iterdir()):
        if path.is_file() and path.name != 'manifest.json':
            digests[path.name] = sha256_file(path)
    manifest = {'schema_version': 2, 'first_day': first_day, 'last_day': last_day,
                'provenance_sha256': sha256_file(provenance_path), 'files': digests}
    if snapshot_metadata is not None:
        manifest['schema_version'] = 3
        manifest['snapshot'] = snapshot_metadata
    write_json(directory / 'manifest.json', manifest)
    return sha256_file(directory / 'manifest.json')


def verify_release(directory, expected_digest=None):
    manifest_digest = sha256_file(directory / 'manifest.json')
    if expected_digest is not None and expected_digest != manifest_digest:
        raise ValueError('Release manifest does not match pinned digest')
    manifest = json.loads((directory / 'manifest.json').read_text())
    if manifest['schema_version'] not in (1, 2, 3, 4, 5, 6, 7, 8) or manifest['first_day'] > manifest['last_day']:
        raise ValueError('Unsupported release schema or window')
    required = ('catalog.npz', 'cvss.npz', 'epss.npy', 'lev.npy', 'epss_metadata.json',
                'ssvc.npy', 'ssvc_facts.jsonl', 'cvss_vectors.jsonl', 'kev.npy', 'labels.npz')
    if any(name not in manifest['files'] for name in required):
        raise ValueError('Release is missing required signal files')
    if manifest['schema_version'] >= 2 and any(name not in manifest['files'] for name in ('descriptions.jsonl', 'cwes.jsonl', 'text_trust.jsonl', 'text_reconstruction_failures.jsonl')):
        raise ValueError('Release is missing required text signal files')
    if manifest['schema_version'] >= 3:
        if any(name not in manifest['files'] for name in ('rejections.npy', 'snapshot_records.jsonl')):
            raise ValueError('Release is missing required snapshot/status files')
        if manifest['last_day'] > manifest['snapshot']['last_complete_day']:
            raise ValueError('Release extends beyond the last complete snapshot day')
    if manifest['schema_version'] >= 4:
        for filename in ('configurations.jsonl', 'affected_products.jsonl', 'product_trust.jsonl', 'product_reconstruction_failures.jsonl', 'affected_notices.jsonl', 'product_sources.json'):
            if filename not in manifest['files']:
                raise ValueError('Release is missing required product signal file: ' + filename)
    if manifest['schema_version'] >= 5:
        for filename in ('affected_history_rules.jsonl', 'affected_history_sources.json'):
            if filename not in manifest['files']:
                raise ValueError('Release is missing required affected history file: ' + filename)
    if manifest['schema_version'] >= 6:
        for filename in ('extended_labels.jsonl', 'evidence_sources.json'):
            if filename not in manifest['files']:
                raise ValueError('Release is missing required evidence file: ' + filename)
    if manifest['schema_version'] >= 7:
        daily_source = manifest.get('point_in_time_epss', {})
        if ('raw_sources.json' not in manifest['files'] or not daily_source.get('parent_manifest_sha256')
                or not daily_source.get('raw_epss_files_verified')):
            raise ValueError('Release is missing schema-7 EPSS provenance')
    if manifest['schema_version'] >= 8 and (EXPLOIT_CODE_FILE not in manifest['files']
                                           or not manifest.get('exploit_code', {}).get('parent_manifest_sha256')):
        raise ValueError('Release is missing schema-8 exploit-code signal or provenance')
    for name, digest in manifest['files'].items():
        path = directory / name
        if path.parent != directory or sha256_file(path) != digest:
            raise ValueError(f'Release file digest mismatch: {name}')
    return manifest, manifest_digest
