"""Build the schema-7 release from pinned local EPSS files and schema 6."""
from datetime import date
import json
from pathlib import Path
import shutil

import numpy as np

from vulnasof.signals.daily import build_daily
from vulnasof.signals.files import sha256_file, verify_release, write_json

PARENT = Path('results/evidence/release')
PARENT_DIGEST = 'dbbec64bcedb05fe4dfb327cd4c72133fb543e6312457c44bccecf1030dfee07'
DESTINATION = Path('results/epss')
DAILY_FILES = ('epss.npy', 'lev.npy', 'epss_metadata.json')


def verify_sources(parent, first_day, last_day):
    raw_pins = json.loads((parent / 'raw_sources.json').read_text())
    metadata = json.loads((parent / 'epss_metadata.json').read_text())
    directories = set()
    for name in raw_pins:
        if Path(name).name.startswith('epss_scores-'):
            directories.add(Path(name).parent)
    source_directory, = directories
    missing_days = set()
    source_count = 0
    for day, observation in zip(range(first_day, last_day + 1), metadata, strict=True):
        if observation['day'] != day:
            raise ValueError('Parent EPSS metadata is out of sequence')
        path = source_directory / f'epss_scores-{date.fromordinal(day)}.csv.gz'
        if observation['source_day'] != day:
            if str(path) in raw_pins or path.exists():
                raise ValueError(f'Parent EPSS substitution conflicts with {path}')
            missing_days.add(day)
            continue
        if sha256_file(path) != raw_pins[str(path)]:
            raise ValueError(f'EPSS source digest mismatch: {path}')
        source_count += 1
    return source_directory, missing_days, source_count


def main():
    manifest, parent_digest = verify_release(PARENT, PARENT_DIGEST)
    first_day, last_day = manifest['first_day'], manifest['last_day']
    source_directory, missing_days, source_count = verify_sources(PARENT, first_day, last_day)
    with np.load(PARENT / 'catalog.npz', allow_pickle=False) as catalog:
        identifiers = catalog['identifiers']
    release = DESTINATION / 'release'
    release.mkdir(parents=True, exist_ok=False)
    inherited_digests = {}
    for name, digest in manifest['files'].items():
        if name not in DAILY_FILES:
            shutil.copyfile(PARENT / name, release / name)
            inherited_digests[name] = digest
    build_daily(release, source_directory, identifiers, first_day, last_day, missing_days)
    manifest['schema_version'] = 7
    manifest['point_in_time_epss'] = {'parent_manifest_sha256': parent_digest,
                                    'raw_epss_files_verified': source_count}
    for name in DAILY_FILES:
        manifest['files'][name] = sha256_file(release / name)
    write_json(release / 'manifest.json', manifest)
    _, release_digest = verify_release(release)
    write_json(DESTINATION / 'inherited_files.json', inherited_digests)
    print(f'Schema-7 manifest SHA-256 {release_digest}', flush=True)


if __name__ == '__main__':
    main()
