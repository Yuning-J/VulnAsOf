"""Completion delays on a single fixed six-arm Two-tier ticket replay."""
from collections import defaultdict
from datetime import date
import json

import numpy as np

from experiments.decision_chain_executable_inference import DRAW_COUNT, PRIMARY, summarize_intervals
from experiments.decision_chain_inputs import FIRST, INVENTORY_COUNT, LAST, SEED
from experiments.decision_chain_llm import AGE_DAYS, POLICIES, SEVERITY, assert_truth_budget_schedules
from experiments.decision_chain_replay import build_runs, replay
from experiments.decision_chain_robustness import make_arms
from experiments.decision_chain_robustness_inference import arm_names, week_counts
from experiments.decision_chain_robustness_measurements import publication_week, read_indicators
from experiments.revision_admission_flow import pair_records
from experiments.revision_batch3_inputs import RESULTS, fingerprints
from experiments.revision_batch3_rankings import prepare_inputs
from experiments.revision_batch3_terminal import DESTINATION, TERMINAL
from experiments.revision_round4_admissions import archived_budgets, covered_pairs
from vulnasof.signals.files import write_csv

ROBUSTNESS = RESULTS / 'decision_chain_robustness'
DELAYS = (0, 1, 3, 7, 14, 21)
ARMS = arm_names('Two-tier', include_terminal=True)
# Matcher order is dated, oracle, terminal. Each has dated then snapshot scores.
CONTRASTS = {
    'total': (-1, 0, 0, 1, 0, 0),
    'terminal_total': (-1, 0, 0, 0, 0, 1),
    'field_timing_r_dated': (-1, 0, 0, 0, 1, 0),
    'field_timing_r_snapshot': (0, -1, 0, 0, 0, 1),
    'interaction_terminal': (1, -1, 0, 0, -1, 1),
    'interaction_oracle': (1, -1, -1, 1, 0, 0),
}


def fixed_dates(model_records):
    reader, inventories, truth, verifiable, alerts = prepare_inputs()
    budgets = archived_budgets(inventories)
    arms = []
    for arm in make_arms(15, include_terminal=True):
        if arm.name in ARMS:
            arms.append(arm)
    runs = build_runs(inventories, truth, verifiable, None, alerts, reader, FIRST, LAST, arms)
    assert_truth_budget_schedules(runs)
    for run in runs:
        if int(run.tickets.sum()) != budgets[run.inventory]:
            raise ValueError(f'Unexpected allowance for {run.inventory}')
    replay(reader, runs, FIRST, LAST, AGE_DAYS, SEVERITY)
    records = pair_records(runs, reader)
    if records.keys() != model_records.keys() or len(records) != 6261:
        raise ValueError('Two-tier and model replay pairs differ')
    for pair, dates in records.items():
        for field in ('publication', 'listing', 'either/Two-tier/dated'):
            if dates[field] != model_records[pair][field]:
                raise ValueError(f'Two-tier rules differ on {field} for {pair}')
    return inventories, records


def delayed_indicators(records, delay):
    indicators = defaultdict(dict)
    for arm in ARMS:
        covered = covered_pairs(records, arm, delay)
        for (inventory, cve), dates in records.items():
            published = dates['publication']
            hit = int((inventory, cve) in covered)
            year = str(date.fromordinal(published).year)
            indicators[PRIMARY, inventory, arm][cve] = publication_week(published), year, hit
    return indicators


def check_indicators(indicators, path):
    reference = {}
    for key, cases in read_indicators(path).items():
        family, _, arm = key
        if family == PRIMARY and arm in ARMS:
            reference[key] = cases
    count = sum(map(len, reference.values()))
    if count != 37566 or reference != indicators:
        raise ValueError('Delay zero does not reproduce all 37,566 archived Two-tier indicators')
    return count


def model_changes(model_records, delay):
    rows = []
    for policy in POLICIES:
        rules = covered_pairs(model_records, f'either/{policy}/dated', delay)
        union = covered_pairs(model_records, f'either+llm/{policy}/dated', delay)
        rows.append((delay, policy, len(rules), len(union), len(union - rules), len(rules - union),
                     len(union) - len(rules)))
    return rows


def run_delay(destination, pins, model_records):
    archive = ROBUSTNESS / 'indicators.csv.gz'
    settings = ROBUSTNESS / 'primary_summary.json'
    pins.update(fingerprints(archive, settings, TERMINAL, DESTINATION / 'terminal.json'))
    design = json.loads(settings.read_text())
    if (design['draws'], design['seed']) != (DRAW_COUNT, SEED):
        raise ValueError('Bootstrap settings differ from the archived replay')
    inventories, records = fixed_dates(model_records)
    baseline = delayed_indicators(records, 0)
    checked = check_indicators(baseline, archive)
    print(f'All {checked:,} primary Two-tier indicators reproduced.', flush=True)
    coverage, effects, changes = [], [], []
    coefficients = np.array(list(CONTRASTS.values()), dtype=np.int64)
    for delay in DELAYS:
        indicators = baseline if delay == 0 else delayed_indicators(records, delay)
        sizes, hits = week_counts(indicators, PRIMARY, inventories, ARMS)
        if sizes.shape != (INVENTORY_COUNT, design['weeks']) or sizes.sum() != design['addressable_cases']:
            raise ValueError('Bootstrap inventory or week counts differ from the archive')
        numerators = np.concatenate((hits, coefficients @ hits), axis=1)
        summary, _ = summarize_intervals(sizes, numerators, [*ARMS, *CONTRASTS])
        for arm, total in zip(ARMS, hits.sum(axis=(0, 2)), strict=True):
            matcher, _, clock = arm.split('/')
            metric = summary['metrics'][arm]
            coverage.append((delay, matcher, clock, int(total), 100 * metric['median']))
        for name in CONTRASTS:
            metric = summary['metrics'][name]
            lower, upper = metric['interval_95']
            effects.append((delay, name, 100 * metric['median'], 100 * lower, 100 * upper,
                            metric['positive'], metric['zero'], metric['negative']))
        changes.extend(model_changes(model_records, delay))
    write_csv(destination / 'delay.csv', ('delay_days', 'effect', 'median_pp', 'lower_95_pp', 'upper_95_pp',
                                         'positive', 'zero', 'negative'), effects)
    write_csv(destination / 'coverage.csv', ('delay_days', 'matcher', 'score_clock', 'covered', 'median_pct'), coverage)
    write_csv(destination / 'model_delay.csv', ('delay_days', 'ranking', 'rules', 'union', 'gained', 'lost', 'net'),
              changes)
    return {'checked_indicators': checked, 'pairs': len(records), 'inventories': len(inventories),
            'weeks': design['weeks'], 'draws': DRAW_COUNT, 'seed': SEED,
            'draws_with_dropped_entries': summary['draws_with_dropped_entries']}
