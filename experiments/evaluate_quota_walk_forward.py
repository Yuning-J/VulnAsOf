"""Evaluate KEV-first quotas on five publication-year cohorts."""
import argparse
from datetime import date
from pathlib import Path

import numpy as np

from experiments.evaluate_allocation import FOLLOWUP, FRACTION, write_new
from vulnasof.engine.kev_quota import QUOTAS, prepare_quota_days
from vulnasof.evaluation.bootstrap import paired_interval
from vulnasof.evaluation.outcomes import fixed_followup_outcomes
from vulnasof.labels.store import read_labels
from vulnasof.signals.files import sha256_file
from vulnasof.signals.reader import SignalReader


YEARS = tuple(range(2022, 2027))
START = date(YEARS[0], 1, 1).toordinal()
STOPS = tuple(date(year + 1, 1, 1).toordinal() for year in YEARS)
PROTOCOL = Path(__file__).resolve().parents[1] / 'docs/protocol.md'


def choose_cap(schedules, publications, labels, first_day, cutoff):
    complete = ((publications >= first_day) & (publications + FOLLOWUP <= cutoff)
                & (labels > publications) & (labels <= publications + FOLLOWUP) & (labels <= cutoff))
    label_days = labels[complete]
    repairs = schedules[:, complete]
    hits = np.count_nonzero((repairs > 0) & (repairs < label_days), axis=1)
    return max(zip(hits, QUOTAS))[1], hits.tolist(), int(np.count_nonzero(complete))


def simulate_walk_forward(days, warmup, published, labels, first_day):
    fixed = np.tile(warmup, (len(QUOTAS), 1))
    walk_forward = warmup.copy()
    selections = []
    for queues in days:
        while len(selections) < len(YEARS):
            year = YEARS[len(selections)]
            cutoff = date(year, 1, 1).toordinal() - 1
            if queues.day <= cutoff:
                break
            cap, train_hits, count = choose_cap(fixed, published, labels, first_day, cutoff)
            selections.append({'year': year, 'quota': cap, 'training_hits_by_quota': train_hits,
                               'training_addressable': count})
        for schedule, quota in zip(fixed, QUOTAS):
            schedule[queues.select(schedule, quota)] = queues.day
        walk_forward[queues.select(walk_forward, selections[-1]['quota'])] = queues.day
    return fixed, walk_forward, selections


def report(fixed, walk_forward, selections, published, labels, end_day):
    outcome = fixed_followup_outcomes(walk_forward, labels, published, end_day, FOLLOWUP)
    selected = (published >= START) & outcome.addressable
    preempted = outcome.preempted[selected]
    publication_days = published[selected]
    repairs = fixed[:, selected]
    fixed_hits = (repairs > 0) & (repairs < labels[selected])
    totals = fixed_hits.sum(axis=1)
    best = max(range(len(QUOTAS)), key=lambda index: (totals[index], QUOTAS[index]))
    rows = []
    for selection, stop in zip(selections, STOPS):
        year = selection['year']
        cohort = (publication_days >= date(year, 1, 1).toordinal()) & (publication_days < stop)
        counts = fixed_hits[:, cohort].sum(axis=1)
        annual = max(range(len(QUOTAS)), key=lambda index: (counts[index], QUOTAS[index]))
        rows.append({**selection, 'addressable': int(cohort.sum()),
                     'fixed_hits_by_quota': counts.tolist(), 'best_fixed_quota': QUOTAS[annual],
                     'best_fixed': int(counts[annual]), 'walk_forward': int(preempted[cohort].sum())})

    difference = preempted.astype(int) - fixed_hits[best]
    point, lower, upper, _ = paired_interval(difference, np.ones_like(preempted), publication_days,
                                             'coverage', 'week', 10_000, 20261122)
    years_ahead = sum(row['walk_forward'] > row['best_fixed'] for row in rows)
    return {
        'years': rows, 'quotas': QUOTAS, 'addressable': int(selected.sum()),
        'fixed_hits_by_quota': totals.tolist(), 'best_fixed': int(totals[best]), 'best_fixed_quota': QUOTAS[best],
        'yearly_hindsight_fixed': sum(row['best_fixed'] for row in rows),
        'walk_forward': int(preempted.sum()), 'paired_difference': point, 'paired_ci_95': [lower, upper],
        'years_above_frontier': years_ahead, 'passed': point >= 0.03 and lower > 0 and years_ahead >= 3,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path, required=True)
    parser.add_argument('--release-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    reader = SignalReader(args.release, args.release_sha256)
    published = reader.catalog['published']
    labels = read_labels(args.release)['kev']
    args.output.mkdir(parents=True, exist_ok=False)
    days, warmup, optimistic, capacities = prepare_quota_days(reader, START, FRACTION)
    fixed, walk_forward, selections = simulate_walk_forward(days, warmup, published, labels,
                                                            reader.manifest['first_day'])
    result = report(fixed, walk_forward, selections, published, labels, reader.manifest['last_day'])
    result.update({'release_sha256': reader.digest, 'protocol_sha256': sha256_file(PROTOCOL),
                   'capacity': FRACTION, 'followup_days': FOLLOWUP})
    write_new(args.output / 'walk-forward.json', result)
    np.savez_compressed(args.output / 'walk-forward.npz', fixed=fixed, walk_forward=walk_forward,
                        warmup=warmup, optimistic=optimistic, capacities=capacities)
    queue_parts = {name: [getattr(queues, name) for queues in days] for name in ('kev', 'first', 'epss')}
    np.savez_compressed(args.output / 'queues.npz', day=[queues.day for queues in days],
                        capacity=[queues.capacity for queues in days],
                        **{name: np.concatenate(parts) for name, parts in queue_parts.items()},
                        **{name + '_offsets': np.cumsum([0] + [len(part) for part in parts])
                           for name, parts in queue_parts.items()})


if __name__ == '__main__':
    main()
