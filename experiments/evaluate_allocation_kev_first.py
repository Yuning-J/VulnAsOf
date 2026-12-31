"""Compare the frozen allocation pilot with the existing KEV-first rule."""
import argparse
import json
from pathlib import Path

import numpy as np

from experiments.evaluate_allocation import (DEVELOPMENT_END, FIXED_QUOTAS, FOLLOWUP, FRACTION,
                                                    metadata, outcomes_for, paired_bound, write_new)
from vulnasof.engine.replay import simulate
from vulnasof.engine.run import make_run
from vulnasof.evaluation.outcomes import summarize_outcomes
from vulnasof.labels.store import read_labels
from vulnasof.signals.files import sha256_file
from vulnasof.signals.reader import SignalReader


def compare_kev_first(reader, evaluation):
    pilot_summary = evaluation / 'summary.json'
    pilot = json.loads(pilot_summary.read_text())
    if any(pilot.get(key) != value for key, value in metadata(reader).items()):
        raise ValueError('Pilot evaluation does not match the release, protocol or frozen code')
    archive = evaluation / 'schedules.npz'
    if sha256_file(archive) != pilot['schedules_sha256']:
        raise ValueError('Archived schedule checksum does not match the pilot evaluation')

    published = reader.catalog['published']
    controls = [make_run(len(published), name, FRACTION, 'inflow', 'primary', -1)
                for name in ('Two-tier', 'KEV-first-Two-tier')]
    capacities = simulate(reader, controls, {}, age_days=3, severity=9.0)
    with np.load(archive, allow_pickle=False) as data:
        schedules = data['remediation_days']
        if schedules.shape != (len(FIXED_QUOTAS) + 1, len(published)):
            raise ValueError('Unexpected number of schedules or CVEs in the pilot archive')
        if not np.array_equal(data['identifiers'], reader.catalog['identifiers']):
            raise ValueError('Archived schedules and release have different CVE ordering')
        if not np.array_equal(data['offered_capacity'], capacities['inflow', FRACTION, 'primary']):
            raise ValueError('KEV-first comparison uses a different daily capacity')
        if not np.array_equal(controls[0].remediation_days, schedules[-2]):
            raise ValueError('Replayed two-tier schedule differs from the archived control')

    labels = read_labels(reader.directory)['kev']
    last_day = reader.manifest['last_day']
    cohort = (published > DEVELOPMENT_END) & (published + FOLLOWUP <= last_day)
    two_tier, dynamic, kev_first = outcomes_for((*schedules[-2:], controls[1].remediation_days),
                                                 published, labels, last_day)
    return {
        'release_sha256': reader.digest,
        'pilot_summary_sha256': sha256_file(pilot_summary),
        'pilot_schedules_sha256': pilot['schedules_sha256'],
        'cohort_first_publication_day': '2024-01-01',
        'cohort_last_publication_day': pilot['last_complete_publication_day'],
        'capacity': FRACTION,
        'followup_days': FOLLOWUP,
        'two_tier': summarize_outcomes(two_tier, cohort),
        'dynamic': summarize_outcomes(dynamic, cohort),
        'kev_first_two_tier': summarize_outcomes(kev_first, cohort),
        'kev_first_minus_dynamic': {
            'coverage': paired_bound(kev_first, dynamic, cohort, published, 'coverage'),
            'exposure_saved_days': paired_bound(kev_first, dynamic, cohort, published, 'exposure'),
            'newly_preempted': int(np.count_nonzero(cohort & kev_first.preempted & ~dynamic.preempted)),
            'no_longer_preempted': int(np.count_nonzero(cohort & dynamic.preempted & ~kev_first.preempted)),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path, required=True)
    parser.add_argument('--release-sha256', required=True)
    parser.add_argument('--evaluation', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    reader = SignalReader(args.release, args.release_sha256)
    write_new(args.output, compare_kev_first(reader, args.evaluation))


if __name__ == '__main__':
    main()
