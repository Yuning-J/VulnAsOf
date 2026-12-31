"""Select an allocation on 2021–2023 and evaluate its frozen configuration."""
import argparse
from dataclasses import asdict
from datetime import date
import json
from pathlib import Path

import numpy as np

from vulnasof.engine.allocation import simulate_allocations
from vulnasof.evaluation.bootstrap import paired_interval
from vulnasof.evaluation.outcomes import fixed_followup_outcomes, summarize_outcomes
from vulnasof.labels.store import read_labels
from vulnasof.policies.allocation import DynamicQuota
from vulnasof.signals.files import sha256_file
from vulnasof.signals.reader import SignalReader


ROOT = Path(__file__).resolve().parents[1]
PROTOCOL = ROOT / 'docs/allocation-pilot.md'
DEVELOPMENT_END = date(2023, 12, 31).toordinal()
FOLLOWUP = 60
FRACTION = 0.15
FIXED_QUOTAS = tuple(range(0, 101, 10))
GRID = tuple(DynamicQuota(minimum, penalty) for minimum in (50, 70, 90) for penalty in (0.0, 0.75))


def outcomes_for(schedules, published, labels, last_day):
    return [fixed_followup_outcomes(row, labels, published, last_day, FOLLOWUP) for row in schedules]


def method_fingerprint():
    files = ('experiments/evaluate_allocation.py', 'vulnasof/engine/allocation.py',
             'vulnasof/policies/allocation.py', 'vulnasof/policies/ranking.py',
             'vulnasof/evaluation/outcomes.py', 'vulnasof/evaluation/bootstrap.py')
    return {filename: sha256_file(ROOT / filename) for filename in files}


def metadata(reader):
    return {'protocol_sha256': sha256_file(PROTOCOL), 'release_sha256': reader.digest,
            'method_sha256': method_fingerprint(), 'capacity': FRACTION, 'followup_days': FOLLOWUP,
            'development_end': str(date.fromordinal(DEVELOPMENT_END))}


def select_setting(reference, records):
    eligible = [record for record in records if record['coverage'] >= reference['coverage']]

    def order(record, retain_coverage):
        outcomes = ((record['mean_exposure'], -record['coverage']) if retain_coverage
                    else (-record['coverage'], record['mean_exposure']))
        return (*outcomes, -record['minimum_first_percent'], -record['displacement_penalty'])

    return min(eligible or records, key=lambda record: order(record, bool(eligible)))


def tune(reader, labels):
    published = reader.catalog['published']
    first_day = reader.manifest['first_day']
    cohort = (published >= first_day) & (published + FOLLOWUP <= DEVELOPMENT_END)
    # Both state progression and labels stop at the cutoff.
    schedules, _, _, _ = simulate_allocations(reader, (100, *GRID), DEVELOPMENT_END, FRACTION)
    known_labels = np.where(labels <= DEVELOPMENT_END, labels, 0)
    summaries = [summarize_outcomes(outcome, cohort)
                 for outcome in outcomes_for(schedules, published, known_labels, DEVELOPMENT_END)]
    reference, *candidate_scores = summaries
    records = [{**asdict(quota), **summary} for quota, summary in zip(GRID, candidate_scores)]
    best = select_setting(reference, records)
    selected = DynamicQuota(best['minimum_first_percent'], best['displacement_penalty'])
    return {**metadata(reader), 'reference': reference, 'grid': records, 'selected': asdict(selected)}


def fixed_frontier(records):
    frontier = []
    for item in sorted(records, key=lambda row: (-row['coverage'], row['mean_exposure'], row['quota'])):
        if not frontier or item['mean_exposure'] < frontier[-1]['mean_exposure']:
            frontier.append(item)
    return list(reversed(frontier))


def paired_bound(dynamic, baseline, cohort, published, metric):
    labelled = cohort & baseline.labelled
    if metric == 'coverage':
        difference = dynamic.preempted.astype(float) - baseline.preempted
    else:
        difference = baseline.exposure_days - dynamic.exposure_days
    point, lower, upper, _ = paired_interval(difference[labelled], baseline.addressable[labelled],
                                             published[labelled], metric, 'week', 10_000, 20261122,
                                             quantiles=(0.05, 0.95))
    return {'difference': point, 'lower_one_sided_95': lower, 'upper_one_sided_95': upper}


def evaluate(reader, labels, tuning, output):
    current_metadata = metadata(reader)
    if any(tuning.get(key) != value for key, value in current_metadata.items()):
        raise ValueError('Tuning record does not match the release, protocol or code')
    selected = DynamicQuota(**tuning['selected'])
    if selected not in GRID:
        raise ValueError('Tuning record does not contain a declared configuration')
    published = reader.catalog['published']
    last_day = reader.manifest['last_day']
    cohort = (published > DEVELOPMENT_END) & (published + FOLLOWUP <= last_day)
    schedules, first_slots, kev_slots, capacities = simulate_allocations(
        reader, (*FIXED_QUOTAS, selected), last_day, FRACTION)
    outcomes = outcomes_for(schedules, published, labels, last_day)
    *fixed, dynamic = outcomes
    baseline = fixed[-1]
    rows = [{'quota': quota, **summarize_outcomes(outcome, cohort)}
            for quota, outcome in zip(FIXED_QUOTAS, fixed)]
    frontier = fixed_frontier(rows)
    summary = summarize_outcomes(dynamic, cohort)
    comparable_exposure = float(np.interp(summary['coverage'], [row['coverage'] for row in frontier],
                                         [row['mean_exposure'] for row in frontier]))
    coverage = paired_bound(dynamic, baseline, cohort, published, 'coverage')
    exposure = paired_bound(dynamic, baseline, cohort, published, 'exposure')
    relative_reduction = exposure['difference'] / rows[-1]['mean_exposure']
    gates = {'coverage_point_preserved': summary['preempted'] >= rows[-1]['preempted'],
             'coverage_lower_at_least_minus_one_point': coverage['lower_one_sided_95'] >= -0.01,
             'exposure_reduction_at_least_20_percent': relative_reduction >= 0.2,
             'exposure_reduction_lower_above_zero': exposure['lower_one_sided_95'] > 0,
             'better_than_fixed_frontier': summary['mean_exposure'] < comparable_exposure}
    result = {**current_metadata, 'selected': tuning['selected'],
              'last_complete_publication_day': str(date.fromordinal(last_day - FOLLOWUP)),
              'fixed_quotas': rows, 'frontier': frontier, 'original': rows[-1], 'dynamic': summary,
              'coverage_contrast': coverage, 'exposure_reduction': exposure,
              'relative_exposure_reduction': relative_reduction, 'matched_frontier_exposure': comparable_exposure,
              'one_third_exposure_reduction': relative_reduction >= 1 / 3,
              'gates': gates, 'passed': all(gates.values())}
    output.mkdir(parents=True, exist_ok=False)
    np.savez_compressed(output / 'schedules.npz', identifiers=reader.catalog['identifiers'],
                        remediation_days=schedules, first_slots=first_slots, known_kev_slots=kev_slots,
                        offered_capacity=capacities)
    result['schedules_sha256'] = sha256_file(output / 'schedules.npz')
    return result


def write_new(path, result):
    with path.open('x') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=('tune', 'evaluate'))
    parser.add_argument('--release', type=Path, required=True)
    parser.add_argument('--release-sha256', required=True)
    parser.add_argument('--tuning', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if (args.phase == 'evaluate') != (args.output is not None):
        parser.error('--output is required for evaluate and unused for tune')
    reader = SignalReader(args.release, args.release_sha256)
    labels = read_labels(args.release)['kev']
    if args.phase == 'tune':
        write_new(args.tuning, tune(reader, labels))
    else:
        result = evaluate(reader, labels, json.loads(args.tuning.read_text()), args.output)
        result['tuning_sha256'] = sha256_file(args.tuning)
        write_new(args.output / 'summary.json', result)


if __name__ == '__main__':
    main()
