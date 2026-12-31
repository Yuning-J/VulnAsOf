"""Resume verified input files and publish one provenance row per archive."""
import csv
from datetime import datetime
import gzip
import hashlib
from pathlib import Path
import re
import zlib

from vulnasof.fetch.models import ProvenanceEntry


def provenance_columns():
    return ('file', 'url', 'retrieved_at', 'sha256', 'bytes')


def parse_entry(row):
    if set(row) != set(provenance_columns()) or any(row[field] is None for field in provenance_columns()):
        raise ValueError('Malformed provenance row')
    if re.fullmatch(r'[0-9a-f]{64}', row['sha256']) is None:
        raise ValueError('Invalid provenance SHA-256')
    byte_count = int(row['bytes'])
    if byte_count < 0:
        raise ValueError('Negative provenance byte count')
    timestamp = datetime.fromisoformat(row['retrieved_at'])
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError('Provenance timestamp has no timezone')
    if not row['url'].startswith('https://'):
        raise ValueError('Provenance URL must use HTTPS')
    return ProvenanceEntry(row['file'], row['url'], row['retrieved_at'], row['sha256'], byte_count)


def read_content(path, compressed):
    content = path.read_bytes()
    return gzip.decompress(content) if compressed else content


def matches_entry(content, entry):
    return len(content) == entry.byte_count and hashlib.sha256(content).hexdigest() == entry.sha256


class ProvenanceStore:
    def __init__(self, directory):
        self.directory = directory.resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / 'provenance.tsv'
        self.entries = {}
        if self.path.exists():
            with self.path.open(newline='', encoding='utf-8') as provenance_file:
                reader = csv.DictReader(provenance_file, delimiter='\t')
                if reader.fieldnames != list(provenance_columns()):
                    raise ValueError('Unexpected provenance columns')
                for row in reader:
                    entry = parse_entry(row)
                    self.target(entry.relative_path)
                    if entry.relative_path in self.entries:
                        raise ValueError(f'Duplicate provenance path: {entry.relative_path}')
                    self.entries[entry.relative_path] = entry
        else:
            self.write_entries(self.entries)

    def target(self, relative_path):
        relative = Path(relative_path)
        if not relative_path or relative.is_absolute() or '..' in relative.parts or relative_path in ('.', 'provenance.tsv') or relative.as_posix() != relative_path:
            raise ValueError(f'Unsafe archive path: {relative_path}')
        target = (self.directory / relative).resolve()
        if not target.is_relative_to(self.directory):
            raise ValueError(f'Archive path leaves output directory: {relative_path}')
        return target

    def read(self, relative_path, url, compressed=False):
        """Read a verified archive, recovering a staged commit if necessary.

        Missing files or provenance rows require a new request. Existing records
        with conflicting URLs or digests fail rather than silently replacing an
        archive of a different query or corrupted bytes.
        """
        target = self.target(relative_path)
        entry = self.entries.get(relative_path)
        if entry is None:
            return None
        if entry.url != url:
            raise ValueError(f'Cached provenance URL differs for {relative_path}: {url}')
        try:
            if target.exists():
                content = read_content(target, compressed)
                if matches_entry(content, entry):
                    return content
        except (gzip.BadGzipFile, EOFError, zlib.error):
            staged_content = self.recover_staged(target, entry, compressed)
            if staged_content is not None:
                return staged_content
            raise
        staged_content = self.recover_staged(target, entry, compressed)
        if staged_content is not None:
            return staged_content
        if target.exists():
            raise ValueError(f'Cached archive differs from provenance: {relative_path}')
        return None

    def recover_staged(self, target, entry, compressed):
        staged = target.with_name(target.name + '.part')
        if staged.exists():
            content = read_content(staged, compressed)
            if matches_entry(content, entry):
                staged.replace(target)
                return content
        return None

    def save(self, relative_path, url, download, compressed=False):
        """Commit raw bytes and provenance through recoverable staging files.

        For compressed archives the digest and byte count describe the expanded
        content. Other archives are recorded exactly as received.
        """
        target = self.target(relative_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        staged = target.with_name(target.name + '.part')
        content = gzip.compress(download.content, mtime=0) if compressed else download.content
        staged.write_bytes(content)
        entry = ProvenanceEntry(relative_path, url, download.retrieved_at.isoformat(),
                                hashlib.sha256(download.content).hexdigest(), len(download.content))
        entries = dict(self.entries)
        entries[relative_path] = entry
        # Publishing provenance first allows a staged archive to complete a commit on resume.
        self.write_entries(entries)
        self.entries = entries
        staged.replace(target)

    def write_entries(self, entries):
        staged = self.path.with_name(self.path.name + '.part')
        with staged.open('w', newline='', encoding='utf-8') as provenance_file:
            writer = csv.DictWriter(provenance_file, fieldnames=provenance_columns(), delimiter='\t', lineterminator='\n')
            writer.writeheader()
            for entry in entries.values():
                writer.writerow({'file': entry.relative_path, 'url': entry.url, 'retrieved_at': entry.retrieved_at,
                                 'sha256': entry.sha256, 'bytes': entry.byte_count})
        staged.replace(self.path)
