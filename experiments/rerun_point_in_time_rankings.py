"""Replay EPSS-dependent rows of the archived retrospective policy grid."""
import argparse
import json
from pathlib import Path

import numpy as np

from experiments.build_point_in_time_epss import DAILY_FILES, PARENT, PARENT_DIGEST
from vulnasof.engine.replay import simulate
from vulnasof.engine.run import make_run
from vulnasof.engine.storage import save_runs
from vulnasof.labels.store import read_labels
from vulnasof.signals.files import sha256_file, verify_release, write_json
from vulnasof.signals.reader import SignalReader

DAILY_POLICIES = ('EPSS', 'LEV', 'SSVC-then-EPSS', 'KEV-first-EPSS', 'Two-tier', 'KEV-first-Two-tier')
NIST_CONTROLS = ('Snapshot-NIST', 'CVSS-NIST')


def verify_reuse_inputs(reader, archive_release, archive_digest):
    parent, _ = verify_release(PARENT, PARENT_DIGEST)
    archive, _ = verify_release(archive_release, archive_digest)
    for name, digest in archive['files'].items():
        if name == 'labels.npz':
            continue
        if digest != parent['files'].get(name):
            raise ValueError(f'Archive differs from schema 6 in {name}')
        if name not in DAILY_FILES and digest != reader.manifest['files'].get(name):
            raise ValueError(f'Archive differs from schema 7 in {name}')
    for field in ('first_day', 'last_day', 'snapshot'):
        if archive[field] != reader.manifest[field]:
            raise ValueError(f'Archive replay metadata differs in {field}')
    archived_labels = read_labels(archive_release)
    labels = read_labels(reader.directory)
    for field, values in archived_labels.items():
        np.testing.assert_array_equal(labels[field], values)
    return labels


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path, required=True)
    parser.add_argument('--release-sha256', required=True)
    parser.add_argument('--archive-release', type=Path, required=True)
    parser.add_argument('--archive-release-sha256', required=True)
    parser.add_argument('--archive-runs', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    reader = SignalReader(args.release, args.release_sha256)
    if reader.manifest['schema_version'] != 7:
        raise ValueError('The retrospective rerun requires schema 7')
    labels = verify_reuse_inputs(reader, args.archive_release, args.archive_release_sha256)
    configuration_path = args.archive_runs / 'runs.json'
    configuration = json.loads(configuration_path.read_text())
    if configuration['release_sha256'] != args.archive_release_sha256:
        raise ValueError('Archived schedules belong to another release')
    schedules_path = args.archive_runs / 'schedules.npy'
    schedules = np.load(schedules_path, mmap_mode='r', allow_pickle=False)
    runs = []
    replay_runs = []
    for row in configuration['runs']:
        run = make_run(len(reader.listings), row['policy'], row['capacity'], row['mode'],
                       row['population'], row['seed'], row['label_set'])
        if run.policy in (*DAILY_POLICIES, *NIST_CONTROLS):
            replay_runs.append(run)
        else:
            run.remediation_days = schedules[row['run']]
            run.offered_capacity = row['offered_capacity']
        runs.append(run)
    simulate(reader, replay_runs, labels, configuration['age_days'], configuration['severity'])
    schedule_changes = []
    for run, row in zip(runs, configuration['runs'], strict=True):
        if run.offered_capacity != row['offered_capacity']:
            raise ValueError('Replay capacity differs from the archive')
        changed = int(np.count_nonzero(run.remediation_days != schedules[row['run']]))
        if run.policy in NIST_CONTROLS and changed:
            raise ValueError('EPSS-independent NIST schedule changed')
        if run.policy in (*DAILY_POLICIES, *NIST_CONTROLS):
            schedule_changes.append({'policy': run.policy, 'capacity': run.fraction, 'changed_cves': changed})
    args.output.mkdir(parents=True, exist_ok=False)
    save_runs(args.output, runs, reader.digest, configuration['age_days'], configuration['severity'])
    write_json(args.output / 'comparison.json', {'archive_release_manifest_sha256': args.archive_release_sha256,
        'archive_runs_sha256': sha256_file(configuration_path), 'archive_schedules_sha256': sha256_file(schedules_path),
        'schema6_manifest_sha256': PARENT_DIGEST, 'schema7_manifest_sha256': reader.digest,
        'replayed_runs': len(replay_runs), 'reused_independent_runs': len(runs) - len(replay_runs),
        'schedule_changes': schedule_changes})


if __name__ == '__main__':
    main()
