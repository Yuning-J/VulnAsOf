"""Reproduce the three archived policies before replaying the two cohort policies."""
import csv
from datetime import date
import gzip
import json
from time import perf_counter

import numpy as np

from experiments.decision_chain_executable_inference import MATCHERS, PRIMARY, summarize_intervals, week_counts
from experiments.decision_chain_executable_rankings import SCENARIO, save_coverage
from experiments.decision_chain_inputs import FIRST, LAST, SEED, verify_file
from experiments.decision_chain_llm_pooled import pooled_summary
from experiments.decision_chain_replay import Arm, build_runs
from experiments.decision_chain_robustness_measurements import read_indicators
from experiments.epss_cohort import COHORT_POLICIES, replay_dated
from experiments.revision_batch3_inputs import RANKINGS, fingerprints, replay_inputs
from experiments.revision_batch3_terminal import DESTINATION, TERMINAL
from vulnasof.signals.files import write_json

REFERENCES = ('EPSS', 'Newest-first', 'CVSS-any')


def prepare_inputs():
    reader, inventories, truth, verifiable, rules = replay_inputs()
    terminal = {}
    verify_file(TERMINAL, json.loads((DESTINATION / 'terminal.json').read_text())['terminal_sha256'])
    with gzip.open(TERMINAL, 'rt') as handle:
        for name, entries in json.load(handle).items():
            terminal[name] = {}
            for column, day in entries.items():
                terminal[name][int(column)] = day
    if terminal.keys() != inventories.keys():
        raise ValueError('Incomplete terminal admission roster')
    return reader, sorted(inventories), truth, verifiable, {'either': rules, 'terminal': terminal}


def policy_results(indicators, inventories, policies):
    names = []
    values = []
    denominators = None
    for policy in policies:
        arms = []
        for matcher in MATCHERS:
            arms.append(f'{matcher}/{policy}/dated')
            names.append(f'{policy}/dated/{matcher}')
        sizes, covered = week_counts(indicators, PRIMARY, inventories, arms)
        if sizes.sum() != 6261 or (denominators is not None and not np.array_equal(sizes, denominators)):
            raise ValueError('Addressable pair counts differ')
        denominators = sizes
        values.append(covered)
        values.append(covered[:, 1:2] - covered[:, 0:1])
        names.append(f'{policy}/dated/m_term')
    counts = np.concatenate(values, axis=1)
    summary, _ = summarize_intervals(denominators, counts, names)
    for name, total in zip(names, counts.sum(axis=(0, 2)), strict=True):
        summary['metrics'][name].update(count=int(total), pooled=int(total) / 6261)
    return summary['metrics']


def compare_rows(filename, arms, compressed=False):
    """Check every field, including annual cells and the dates of each pair."""
    opener = gzip.open if compressed else open
    count = 0
    with opener(RANKINGS / ('primary_' + filename), 'rt', newline='') as archive, \
            opener(DESTINATION / ('reference_' + filename), 'rt', newline='') as actual:
        rows = csv.DictReader(archive)
        replayed = csv.DictReader(actual)
        index = {}
        for row in replayed:
            key = row['inventory'], row['arm'], row['cve' if compressed else 'publication_year']
            if key in index:
                raise ValueError(f'Duplicate replay cell {key}')
            index[key] = row
        for row in rows:
            if row['arm'] in arms:
                key = row['inventory'], row['arm'], row['cve' if compressed else 'publication_year']
                if index.pop(key, None) != row:
                    raise ValueError(f'Archived {filename} differs for {key}')
                count += 1
        if index:
            raise ValueError(f'Unexpected replay cells in {filename}')
    return count


def reproduce(runs, metrics):
    arms = set()
    with (RANKINGS / 'allowances.csv').open(newline='') as handle:
        budgets = {}
        for row in csv.DictReader(handle):
            budgets[row['inventory']] = int(row['primary_tickets'])
    for run in runs:
        if int(run.tickets.sum()) != budgets[run.inventory]:
            raise ValueError('Ticket budget differs')
        arms.add(run.arm.name)
    checks = {'budgets': len(budgets), 'outcome_rows': compare_rows('outcomes.csv', arms),
              'pair_flags': compare_rows('indicators.csv.gz', arms, compressed=True)}
    archive = json.loads((RANKINGS / 'summary.json').read_text())
    if archive['seed'] != SEED or archive['draws'] != 10000 or archive['part_a']['addressable_pairs'] != 6261:
        raise ValueError('Archived bootstrap or sample differs')
    for name, row in metrics.items():
        for field, value in archive['part_a']['metrics'][name].items():
            if row[field] != value:
                raise ValueError(f'Archived {name} {field} differs')
    if checks != {'budgets': 200, 'outcome_rows': 7200, 'pair_flags': 56349}:
        raise ValueError(f'Incomplete reproduction {checks}')
    checks['summary_metrics'] = len(metrics)
    return checks


def contrasts(inventories, indicators):
    arms = ['either/EPSS-cohort/dated']
    for policy in REFERENCES:
        arms.append(f'either/{policy}/dated')
    counts, covered = week_counts(indicators, PRIMARY, inventories, arms)
    return pooled_summary(counts, covered[:, :1] - covered[:, 1:], REFERENCES)


def run_policies(inputs, policies, stem):
    reader, inventories, truth, verifiable, alerts = inputs
    arms = []
    for policy in policies:
        for matcher in MATCHERS:
            arms.append(Arm(SCENARIO, matcher, policy, 'dated', 15, 'Two-tier'))
    runs = build_runs(inventories, truth, verifiable, None, alerts, reader, FIRST, LAST, arms)
    missing = replay_dated(reader, runs, cohort=policies == COHORT_POLICIES)
    indicators, _, _ = save_coverage(DESTINATION, stem, PRIMARY, runs, reader, inventories, yearly=True)
    return runs, indicators, policy_results(indicators, inventories, policies), missing


def run_rankings():
    start = perf_counter()
    pins = fingerprints(RANKINGS / 'primary_outcomes.csv', RANKINGS / 'primary_indicators.csv.gz',
                        RANKINGS / 'summary.json', RANKINGS / 'allowances.csv')
    inputs = prepare_inputs()
    inventories = inputs[1]
    runs, indicators, metrics, missing = run_policies(inputs, REFERENCES, 'reference')
    checks = reproduce(runs, metrics)
    del runs
    checked = perf_counter()
    write_json(DESTINATION / 'reproduction.json', {'checks': checks, 'inputs': pins, 'seconds': checked - start})
    print('Exact reproduction passed', checks, flush=True)
    _, cohort, extra, gaps = run_policies(inputs, COHORT_POLICIES, 'cohort')
    if gaps != missing:
        raise ValueError('Inconsistent EPSS metadata')
    metrics.update(extra)
    indicators.update(cohort)
    short = {}
    for stem in ('reference', 'cohort'):
        short.update(read_indicators(DESTINATION / f'{stem}_indicators.csv.gz', maximum_listing_lag=7))
    summary = {'metrics': metrics, 'all': contrasts(inventories, indicators),
               'within_7_days': contrasts(inventories, short),
               'missing_files': list(map(str, map(date.fromordinal, missing)))}
    summary['cohort_and_contrasts_seconds'] = perf_counter() - checked
    write_json(DESTINATION / 'summary.json', summary)
    print('Completed both cohort rankings and paired contrasts.', flush=True)
