"""Validate archived bytes against stored-byte or expanded-JSON provenance."""
import csv
import gzip
import hashlib

from vulnasof.signals.files import iter_read, sha256_file


def verify_provenance(provenance_path, directories):
    entries = {}
    with provenance_path.open(newline='') as provenance_file:
        for entry in csv.DictReader(provenance_file, delimiter='\t'):
            name = entry['file']
            if name in entries:
                raise ValueError(f'Duplicate provenance path: {name}')
            entries[name] = entry
    archive_digests = {}
    for directory in directories:
        for path in sorted(directory.glob('*.gz')):
            name = str(path.relative_to(provenance_path.parent))
            if name not in entries:
                raise ValueError(f'Archive has no provenance: {name}')
            entry = entries[name]
            digest = sha256_file(path)
            archive_digests[str(path)] = digest
            if digest == entry['sha256'] and path.stat().st_size == int(entry['bytes']):
                continue
            if not name.endswith('.json.gz'):
                raise ValueError(f'Archive differs from provenance: {name}')
            expanded_digest = hashlib.sha256()
            expanded_size = 0
            with gzip.open(path, 'rb') as archive_file:
                for chunk in iter_read(archive_file):
                    expanded_digest.update(chunk)
                    expanded_size += len(chunk)
            if expanded_digest.hexdigest() != entry['sha256'] or expanded_size != int(entry['bytes']):
                raise ValueError(f'Expanded history differs from provenance: {name}')
    return archive_digests
