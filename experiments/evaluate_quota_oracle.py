"""Bound the value of choosing legal daily quota caps with hindsight."""
import argparse
from datetime import date
import json
from pathlib import Path

import numpy as np

from experiments.evaluate_allocation import FOLLOWUP, write_new
from experiments.evaluate_quota_walk_forward import PROTOCOL, START, STOPS, YEARS
from vulnasof.engine.kev_quota import QUOTAS, QuotaDay
from vulnasof.evaluation.outcomes import fixed_followup_outcomes
from vulnasof.labels.store import read_labels
from vulnasof.reference.quota_oracle import (guide_schedule, hindsight_schedule, improve_schedule, optimistic_actions,
                                           protect_schedule, relaxed_oracle, score)
from vulnasof.signals.files import sha256_file
from vulnasof.signals.reader import SignalReader


def load_queues(path):
    def get_slice(name, index):
        offsets = archive[name + '_offsets']
        return archive[name][offsets[index]:offsets[index + 1]]

    with np.load(path, allow_pickle=False) as data:
        archive = {key: data[key] for key in data.files}
    return [QuotaDay(int(day), int(capacity), *(get_slice(name, index) for name in ('kev', 'first', 'epss')))
            for index, (day, capacity) in enumerate(zip(archive['day'], archive['capacity']))]


def evaluate_oracle(reader, directory):
    prior = json.loads((directory / 'walk-forward.json').read_text())
    if prior['release_sha256'] != reader.digest or prior['protocol_sha256'] != sha256_file(PROTOCOL):
        raise ValueError('Walk-forward artifacts belong to a different release or protocol')
    published = reader.catalog['published']
    labels = read_labels(reader.directory)['kev']
    with np.load(directory / 'walk-forward.npz', allow_pickle=False) as archive:
        fixed, warmup, earliest = (archive[key] for key in ('fixed', 'warmup', 'optimistic'))
    days = load_queues(directory / 'queues.npz')
    outcomes = fixed_followup_outcomes(warmup, labels, published, reader.manifest['last_day'], FOLLOWUP)
    mask = outcomes.addressable & (published >= START)
    deadlines = np.where(mask, labels, 0)
    actions = list(optimistic_actions(days, earliest, deadlines))
    print(f'Bound includes {len(actions)} decision days', flush=True)
    upper, relaxed_plan, message = relaxed_oracle(actions)
    quota = prior['best_fixed_quota']
    best = fixed[QUOTAS.index(quota)]
    caps = np.full(len(days), quota, dtype=np.int16)
    records = []
    for preference in QUOTAS:
        for forced in (None, relaxed_plan):
            trial, trial_caps = hindsight_schedule(days, warmup, deadlines, preference, forced)
            records.append({'tie_cap': preference, 'forced_relaxation': forced is not None,
                            'hits': int(score(trial, deadlines))})
            if score(trial, deadlines) > score(best, deadlines):
                best, caps = trial, trial_caps

    best, caps = improve_schedule(days, deadlines, actions, fixed, best, caps)
    if score(best, deadlines) < upper:
        best, caps = guide_schedule(days, deadlines, actions, best, caps)
    if score(best, deadlines) < upper:
        best, caps = protect_schedule(days, earliest, deadlines, best, caps)
    count = int(score(best, deadlines))
    if count > upper:
        raise ValueError('Hindsight witness invalidates the claimed upper bound')
    rows = []
    hits = (best > 0) & (best < deadlines)
    for year, stop in zip(YEARS, STOPS):
        cohort = (published >= date(year, 1, 1).toordinal()) & (published < stop)
        rows.append({'year': year, 'hits_in_daily_schedule': int((hits & cohort).sum()),
                     'earliest_possible_hits': int((cohort & mask & (earliest > 0) & (earliest < deadlines)).sum())})
    result = {'daily_feasible': count, 'daily_upper_bound': upper, 'optimal': count == upper,
              'relaxation_status': message, 'yearly': rows, 'greedy_trials': records,
              'pool_addressable': prior['addressable'], 'pool_best_fixed': prior['best_fixed'],
              'yearly_hindsight_fixed': prior['yearly_hindsight_fixed'],
              'release_sha256': reader.digest, 'protocol_sha256': prior['protocol_sha256']}
    return result, best, caps


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path, required=True)
    parser.add_argument('--release-sha256', required=True)
    parser.add_argument('--walk-forward', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    reader = SignalReader(args.release, args.release_sha256)
    result, schedule, caps = evaluate_oracle(reader, args.walk_forward)
    args.output.mkdir(parents=True, exist_ok=False)
    write_new(args.output / 'oracle.json', result)
    np.savez_compressed(args.output / 'oracle.npz', remediation_days=schedule, cap=caps)


if __name__ == '__main__':
    main()
