"""Independently verify schedule eligibility and daily capacity accounting."""
import argparse
import json
from pathlib import Path

import numpy as np

from vulnasof.signals.files import verify_release, write_csv


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path, required=True)
    parser.add_argument('--release-sha256', required=True)
    parser.add_argument('--runs', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    manifest, digest = verify_release(arguments.release, arguments.release_sha256)
    with np.load(arguments.release / 'catalog.npz', allow_pickle=False) as catalog:
        published = catalog['published']
        identifiers = catalog['identifiers']
    rejection_days = np.load(arguments.release / 'rejections.npy', allow_pickle=False) if manifest['schema_version'] >= 3 else np.zeros(len(published), dtype=np.int32)
    metadata = json.loads((arguments.runs / 'runs.json').read_text())['runs']
    schedules = np.load(arguments.runs / 'schedules.npy', mmap_mode='r', allow_pickle=False)
    first_day = manifest['first_day']
    last_day = manifest['last_day']
    day_count = last_day - first_day + 1
    primary = published >= first_day
    arrivals = np.bincount(published[primary] - first_day, minlength=day_count)
    trailing = np.concatenate(([0], np.convolve(arrivals, np.ones(28, dtype=np.int32))[:day_count - 1]))
    rows = []
    for run in metadata:
        remediation_days = schedules[run['run']]
        completed = remediation_days > 0
        universe_size = len(published) if run['population'] == 'legacy' else np.count_nonzero(primary)
        if run['mode'] == 'inflow':
            capacity = np.rint(run['capacity'] * trailing / 28).astype(np.int32)
        else:
            capacity = np.full(day_count, int(np.floor(run['capacity'] * universe_size / day_count)), dtype=np.int32)
        eligibility_valid = np.all(remediation_days[completed] >= np.maximum(published[completed], first_day))
        horizon_valid = np.all(remediation_days[completed] <= last_day)
        primary_valid = run['population'] == 'legacy' or not np.any(completed & ~primary)
        counts = np.bincount(remediation_days[completed] - first_day, minlength=day_count)
        capacity_valid = len(counts) == len(capacity) and np.all(counts <= capacity)
        accounting_valid = int(np.sum(capacity)) == run['offered_capacity'] and int(np.sum(completed)) == run['total_remediations']
        rejection_valid = not np.any(completed & (rejection_days > 0) & (remediation_days >= rejection_days))
        for identifier, retired_day, resumed_day in manifest.get('snapshot', {}).get('rejection_pauses', []):
            column = int(np.searchsorted(identifiers, identifier))
            rejection_valid &= not retired_day <= remediation_days[column] < resumed_day
        rows.append([run['run'], run['policy'], run['capacity'], run['mode'], run['population'], eligibility_valid,
                     horizon_valid, primary_valid, capacity_valid, accounting_valid, rejection_valid, int(np.sum(counts)), int(np.sum(capacity) - np.sum(counts)), digest])
    write_csv(arguments.output, ['run', 'policy', 'capacity', 'mode', 'population', 'publication_valid', 'horizon_valid',
                                 'universe_valid', 'capacity_valid', 'accounting_valid', 'rejection_valid', 'remediations', 'unused_capacity', 'release_sha256'], rows)
    if any(not all(row[5:11]) for row in rows):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
