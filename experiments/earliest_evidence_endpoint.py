"""Endpoint sensitivity using earliest dated exploitation evidence on the archived schedules."""
from collections import defaultdict
import csv
from datetime import date
import json
from pathlib import Path

import numpy as np

from experiments.decision_chain_executable_inference import DRAW_COUNT, PRIMARY, summarize_intervals
from experiments.decision_chain_inputs import FIRST, INVENTORY_COUNT, LAST, SEED
from experiments.decision_chain_llm import AGE_DAYS, SEVERITY, assert_truth_budget_schedules
from experiments.decision_chain_replay import build_runs, replay
from experiments.decision_chain_robustness import make_arms
from experiments.decision_chain_robustness_inference import arm_names, week_counts
from experiments.decision_chain_robustness_measurements import publication_week, read_indicators
from experiments.revision_admission_flow import pair_records
from experiments.revision_batch3_inputs import RESULTS, fingerprints
from experiments.revision_batch3_rankings import prepare_inputs
from experiments.revision_batch3_terminal import DESTINATION, TERMINAL
from experiments.revision_round4_admissions import archived_budgets
from vulnasof.signals.files import write_csv, write_json

ROBUSTNESS = RESULTS / 'decision_chain_robustness'
EVIDENCE_DATES = RESULTS / 'exploitation_evidence_dates_v1/run/scores/per_cve.csv'
OUTPUT = RESULTS / 'earliest_evidence_endpoint_v1'
POLICIES = ('Two-tier', 'CVSS-any')
ARMS = arm_names('Two-tier', include_terminal=True) + arm_names('CVSS-any', include_terminal=True)

# Arm indices per policy block (6 arms: either/dated, either/snapshot, snapshot/dated, snapshot/snapshot, terminal/dated, terminal/snapshot)
CONTRASTS = {
    'total': (-1, 0, 0, 1, 0, 0),
    'oracle_matching': (-1, 0, 1, 0, 0, 0),
    'ranking': (-1, 1, 0, 0, 0, 0),
    'interaction_oracle': (1, -1, -1, 1, 0, 0),
    'field_timing_dated': (-1, 0, 0, 0, 1, 0),
    'field_timing_snapshot': (0, -1, 0, 0, 0, 1),
    'interaction_terminal': (1, -1, 0, 0, -1, 1),
}


def load_evidence_dates(path):
    """Load structured four-source and exploratory public-statement dates per CVE."""
    dates = {}
    with path.open(newline='') as handle:
        for row in csv.DictReader(handle):
            repo = date.fromisoformat(row['repository_date']).toordinal() if row['repository_date'] else None
            model = date.fromisoformat(row['model_date']).toordinal() if row['model_date'] else None
            dates[row['cve']] = {
                'publication': date.fromisoformat(row['publication_date']).toordinal(),
                'listing': date.fromisoformat(row['listing_date']).toordinal(),
                'repository': repo,
                'model': model,
            }
    return dates


def rebuild_records():
    """Rebuild archived ticket dates and verify all 75,132 primary indicators."""
    reader, inventories, truth, verifiable, alerts = prepare_inputs()
    budgets = archived_budgets(inventories)
    arms = [arm for arm in make_arms(15, include_terminal=True) if arm.name in ARMS]
    runs = build_runs(inventories, truth, verifiable, None, alerts, reader, FIRST, LAST, arms)
    assert_truth_budget_schedules(runs)
    for run in runs:
        if int(run.tickets.sum()) != budgets[run.inventory]:
            raise ValueError(f'Unexpected allowance for {run.inventory}')
    replay(reader, runs, FIRST, LAST, AGE_DAYS, SEVERITY)
    records = pair_records(runs, reader)
    if len(records) != 6261:
        raise ValueError(f'Expected 6,261 addressable pairs, got {len(records)}')
    return inventories, records


def endpoint_ordinal(base_listing, evidence_row, mode):
    if mode == 'kev_listing':
        return base_listing
    if mode.startswith('structured'):
        other = evidence_row['repository']
        return min(base_listing, other) if other is not None else base_listing
    if mode.startswith('public_statement'):
        other = evidence_row['model']
        return min(base_listing, other) if other is not None else base_listing
    raise ValueError(f'Unknown endpoint mode: {mode}')


def build_indicators(records, evidence_dates, mode, post_pub_only):
    indicators = defaultdict(dict)
    kept_pairs = 0
    kept_cves = set()
    kept_inventories = set()
    for (inventory, cve), dates in records.items():
        ev = evidence_dates[cve]
        if ev['listing'] != dates['listing'] or ev['publication'] != dates['publication']:
            raise ValueError(f'Date mismatch for {cve}')
        cutoff = endpoint_ordinal(dates['listing'], ev, mode)
        if post_pub_only and cutoff <= dates['publication']:
            continue
        kept_pairs += 1
        kept_cves.add(cve)
        kept_inventories.add(inventory)
        published = dates['publication']
        week = publication_week(published)
        year = str(date.fromordinal(published).year)
        for arm in ARMS:
            selected = dates[arm]
            hit = int(0 < selected < cutoff)
            indicators[PRIMARY, inventory, arm][cve] = week, year, hit
    return indicators, {'pairs': kept_pairs, 'cves': len(kept_cves), 'inventories': len(kept_inventories)}


def check_baseline(indicators, archive_path):
    reference = {
        key: cases
        for key, cases in read_indicators(archive_path).items()
        if key[0] == PRIMARY and key[2] in ARMS
    }
    count = sum(map(len, reference.values()))
    if count != 75132 or reference != indicators:
        raise ValueError(f'Baseline mismatch: expected 75,132 matching indicators, got {count}')
    return count


def summarize_variant(name, mode, post_pub_only, records, evidence_dates, inventories):
    indicators, scope = build_indicators(records, evidence_dates, mode, post_pub_only)
    arm_rows = []
    contrast_rows = []
    coefficients = np.array(list(CONTRASTS.values()), dtype=np.int64)
    for policy in POLICIES:
        policy_arms = arm_names(policy, include_terminal=True)
        # Filter to inventories with >=1 kept pair so denominators stay positive.
        active_inventories = [
            inv for inv in inventories if indicators.get((PRIMARY, inv, policy_arms[0]))
        ]
        sizes, hits = week_counts(indicators, PRIMARY, active_inventories, policy_arms)
        numerators = np.concatenate((hits, coefficients @ hits), axis=1)
        summary, _ = summarize_intervals(sizes, numerators, [*policy_arms, *CONTRASTS])
        for arm, total in zip(policy_arms, hits.sum(axis=(0, 2)), strict=True):
            matcher, _, clock = arm.split('/')
            metric = summary['metrics'][arm]
            lo, hi = metric['interval_95']
            arm_rows.append((
                name, policy, matcher, clock, scope['inventories'], scope['cves'], scope['pairs'],
                int(total), round(100 * int(total) / scope['pairs'], 2),
                round(100 * metric['median'], 2), round(100 * lo, 2), round(100 * hi, 2),
            ))
        for cname in CONTRASTS:
            metric = summary['metrics'][cname]
            lo, hi = metric['interval_95']
            contrast_rows.append((
                name, policy, cname, scope['inventories'], scope['cves'], scope['pairs'],
                round(100 * metric['median'], 2), round(100 * lo, 2), round(100 * hi, 2),
                metric['positive'], metric['zero'], metric['negative'],
                summary['draws_with_dropped_entries'],
            ))
    return indicators, scope, arm_rows, contrast_rows


def main():
    OUTPUT.mkdir(exist_ok=False)
    archive = ROBUSTNESS / 'indicators.csv.gz'
    settings = ROBUSTNESS / 'primary_summary.json'
    pins = fingerprints(archive, settings, TERMINAL, DESTINATION / 'terminal.json', EVIDENCE_DATES)
    design = json.loads(settings.read_text())
    if (design['draws'], design['seed']) != (DRAW_COUNT, SEED):
        raise ValueError('Bootstrap settings differ from archived robustness run')

    evidence_dates = load_evidence_dates(EVIDENCE_DATES)
    inventories, records = rebuild_records()

    variants = [
        ('kev_listing', 'kev_listing', False),
        ('structured_all', 'structured', False),
        ('structured_postpub', 'structured', True),
        ('public_statement_all', 'public_statement', False),
        ('public_statement_postpub', 'public_statement', True),
    ]

    all_arms = []
    all_contrasts = []
    baseline_checked = 0
    scopes = {}
    for name, mode, post_pub_only in variants:
        indicators, scope, arm_rows, contrast_rows = summarize_variant(
            name, mode, post_pub_only, records, evidence_dates, inventories
        )
        if name == 'kev_listing':
            baseline_checked = check_baseline(indicators, archive)
            print(f'Verified {baseline_checked:,} baseline indicators against archive.', flush=True)
        scopes[name] = scope
        all_arms.extend(arm_rows)
        all_contrasts.extend(contrast_rows)

    write_csv(
        OUTPUT / 'arms.csv',
        ('endpoint', 'policy', 'matcher', 'clock', 'inventories', 'cves', 'pairs',
         'covered_pairs', 'pooled_pct', 'median_pct', 'ci_low_pct', 'ci_high_pct'),
        all_arms,
    )
    write_csv(
        OUTPUT / 'contrasts.csv',
        ('endpoint', 'policy', 'contrast', 'inventories', 'cves', 'pairs',
         'median_pp', 'ci_low_pp', 'ci_high_pp', 'positive', 'zero', 'negative', 'dropped_draws'),
        all_contrasts,
    )
    write_json(
        OUTPUT / 'summary.json',
        {
            'baseline_checked_indicators': baseline_checked,
            'bootstrap_draws': DRAW_COUNT,
            'bootstrap_seed': SEED,
            'scopes': scopes,
            'inputs_sha256': pins,
        },
    )
    print(f'Wrote results to {OUTPUT}')


if __name__ == '__main__':
    main()
