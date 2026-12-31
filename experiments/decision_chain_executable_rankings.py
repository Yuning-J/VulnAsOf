"""Run the fixed offline decision-chain rankings and allowance study."""
from collections import defaultdict
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from statistics import median
from time import perf_counter

from experiments.check_products import point_groups
from experiments.decision_chain_executable_allowance import CAPACITY_PCT, count_2023_affected, pre_replay_tickets
from experiments.decision_chain_executable_inference import (
    DATED_POLICIES, DRAW_COUNT, FIXED, FOLLOW_UP, MATCHERS, PRIMARY, factorial_summary, rankings_summary,
)
from experiments.decision_chain_inputs import FIRST, LAST, RELEASE_PIN, SEED, cohort_columns, inventory_index, project_truth, verify_file
from experiments.decision_chain_matching import first_inventory_alerts, terminal_inventory_matches
from experiments.decision_chain_outcomes import YEARS
from experiments.decision_chain_replay import Arm, build_runs, eligible_snapshot_entries, replay
from experiments.decision_chain_robustness import expected_rows
from experiments.decision_chain_robustness_inference import CLOCKS, CORE_MATCHERS, POLICIES, arm_names
from experiments.decision_chain_robustness_measurements import (
    check_outcome_rows, read_indicators, reconstruct_coverage, write_measurements,
)
from experiments.decision_chain_terminal_inputs import load_terminal_inputs
from experiments.matching_inputs import read_records
from vulnasof.signals.files import sha256_file, write_csv, write_json
from vulnasof.signals.reader import SignalReader

DESTINATION = Path('results/decision_chain_executable_rankings')
SCENARIO = 'executable_rankings'


def primary_arms():
    """Return the 24 ranking arms and two snapshot CVSS-any factorial references."""
    arms = []
    for policy in DATED_POLICIES:
        for matcher in MATCHERS:
            arms.append(Arm(SCENARIO, matcher, policy, 'dated', CAPACITY_PCT, 'Two-tier'))
    for policy, matchers in (('Two-tier', MATCHERS), ('CVSS-any', CORE_MATCHERS)):
        for matcher in matchers:
            arms.append(Arm(SCENARIO, matcher, policy, 'snapshot', CAPACITY_PCT, 'Two-tier'))
    return arms


def fixed_arms():
    """Return both core factorials and the two Two-tier terminal arms."""
    arms = []
    for policy in POLICIES:
        matchers = MATCHERS if policy == 'Two-tier' else CORE_MATCHERS
        for matcher in matchers:
            for clock in CLOCKS:
                arms.append(Arm(SCENARIO, matcher, policy, clock, CAPACITY_PCT, 'Two-tier'))
    return arms


def prepare_inputs(results, destination):
    """Load pinned local inputs, pre-replay counts and the dated and terminal admissions."""
    chain = results / 'decision_chain'
    stage2 = results / 'stage2'
    reader = SignalReader(results / 'epss' / 'release', RELEASE_PIN)
    if reader.manifest['schema_version'] != 7 or reader.manifest['last_day'] != LAST:
        raise ValueError('Unexpected release schema or final score day')
    terminal = chain / 'terminal_matcher'
    archive_pins = json.loads((terminal / 'inputs.json').read_text())['baseline_files']
    archived_digests = {}
    for filename in ('inventories.json', 'outcomes.csv'):
        archived_digests[filename] = verify_file(chain / filename, archive_pins[filename])
    for filename in ('outcomes.csv', 'contrasts.csv'):
        archived_digests[f'terminal_matcher/{filename}'] = sha256_file(terminal / filename)
    cohort = cohort_columns(reader)
    records, dictionary, affected, groups, provenance = load_terminal_inputs(reader, stage2, chain, cohort)
    inventories = groups['sampled']
    owners = inventory_index(inventories)
    publications = reader.catalog['published']
    if LAST - max(publications[list(cohort.values())]) < FOLLOW_UP:
        raise ValueError('The cohort lacks 60 days of follow-up')
    affected_2023 = count_2023_affected(publications, point_groups(reader.directory / 'configurations.jsonl'), owners)
    schedules = {}
    for inventory in inventories:
        schedules[inventory] = pre_replay_tickets(affected_2023[inventory], LAST)
    truth, verifiable = project_truth(stage2 / 'final_truth.jsonl', cohort, owners)
    print('Verified inputs and computed 2023-based ticket schedules', flush=True)
    alerts = first_inventory_alerts(records, cohort, dictionary, None, owners, LAST)
    print('Computed dated matching histories', flush=True)
    _, terminal_matches = terminal_inventory_matches(
        read_records(stage2 / 'records.jsonl'), cohort, affected, dictionary, owners, LAST,
    )
    alerts['terminal'] = defaultdict(dict)
    for inventory in inventories:
        alerts['terminal'][inventory] = eligible_snapshot_entries(reader, terminal_matches[inventory])
    write_json(destination / 'inputs.json', {
        **provenance, 'verified_release_files': reader.manifest['files'], 'archived_comparison_files': archived_digests,
        'cohort_cves': len(cohort), 'brief_sha256': sha256_file(results / 'tasks/TASK_decision_chain_executable_rankings.md'),
    })
    return reader, inventories, truth, verifiable, alerts, affected_2023, schedules


def save_coverage(destination, stem, family, runs, reader, inventories, *, yearly=False):
    """Save evaluator outcomes and indicators and reconcile every arm/inventory cell."""
    families = {}
    for inventory in inventories:
        families[inventory] = (family, inventory)
    arms = set()
    for run in runs:
        arms.add(run.arm.name)
    indicators_path = destination / f'{stem}_indicators.csv.gz'
    outcomes_path = destination / f'{stem}_outcomes.csv'
    write_measurements(indicators_path, outcomes_path, runs, reader, families, LAST, yearly=yearly, include_listing=True)
    indicators = read_indicators(indicators_path)
    coverage = reconstruct_coverage(indicators)
    years = ('all', *YEARS) if yearly else ('all',)
    expected = expected_rows(families, arms, years)
    if {key for key in coverage if key[-1] in years} - expected:
        raise ValueError(f'Unexpected indicator coverage cells for {stem}')
    checked = check_outcome_rows(outcomes_path, coverage, expected)
    return indicators, coverage, checked


def check_archives(chain, inventories, coverage):
    """Stop on any archival coverage mismatch or terminal timing mismatch."""
    families = {}
    for inventory in inventories:
        families[inventory] = (PRIMARY, inventory)
    core = arm_names('Two-tier', False) + arm_names('CVSS-any', False)
    terminal = arm_names('Two-tier', True)[-2:]
    checks = {
        'archive_core_cells': check_outcome_rows(
            chain / 'outcomes.csv', coverage, expected_rows(families, core, ('all', *YEARS)),
            archived_family=PRIMARY, allowed_arms=core, allowed_scenarios=('primary', 'ranking'),
            allowed_inventories=inventories,
        ),
        'archive_terminal_cells': check_outcome_rows(
            chain / 'terminal_matcher/outcomes.csv', coverage, expected_rows(families, terminal, ('all',)),
            archived_family=PRIMARY, allowed_arms=terminal, allowed_inventories=inventories,
        ),
    }
    paired_timing = {'dated': [], 'snapshot': []}
    checked = set()
    with (chain / 'terminal_matcher/contrasts.csv').open(newline='') as handle:
        for row in csv.DictReader(handle):
            inventory = row['inventory']
            if inventory not in inventories or not row['effect'].startswith('field_timing_r_'):
                continue
            clock = row['effect'].removeprefix('field_timing_r_')
            term = coverage[(PRIMARY, inventory, f'terminal/Two-tier/{clock}', 'all')]
            dated = coverage[(PRIMARY, inventory, f'either/Two-tier/{clock}', 'all')]
            difference = term[1] - dated[1]
            fraction = difference / dated[0]
            if (inventory, clock) in checked or (dated[0], difference, fraction) != (
                    int(row['addressable']), int(row['difference_cves']), float(row['difference'])):
                raise ValueError(f'Archived field timing differs for {inventory}/{clock}')
            checked.add((inventory, clock))
            paired_timing[clock].append(fraction)
    if len(checked) != 2 * len(inventories):
        raise ValueError('Archived terminal timing is missing inventory/clock cells')
    medians = {}
    for clock, reference in (('dated', '3.1'), ('snapshot', '21.8')):
        medians[clock] = median(paired_timing[clock])
        if f'{100 * medians[clock]:.1f}' != reference:
            raise ValueError(f'Archival median field timing differs under {clock} scores')
    return {**checks, 'archive_terminal_timing_cells': len(checked), 'terminal_timing_medians': medians}


def compare_prefix(inventories, primary_coverage, prefix_coverage):
    """Count inventories with identical coverage after changing the listed order."""
    comparison = {}
    for matcher in CORE_MATCHERS:
        differing = []
        arm = f'{matcher}/Two-tier/dated'
        for inventory in inventories:
            primary = primary_coverage.get((PRIMARY, inventory, arm, 'all'))
            prefix = prefix_coverage.get(('fifo_prefix', inventory, arm, 'all'))
            if primary != prefix:
                differing.append(inventory)
        comparison[matcher] = {'identical': len(inventories) - len(differing), 'differing': differing}
    return comparison


def write_allowances(destination, runs, inventories, counts, schedules):
    """Record both allowance totals and the 2023 calibration count for each inventory."""
    primary = {}
    for run in runs:
        primary.setdefault(run.inventory, int(run.tickets.sum()))
    rows = []
    ratios = []
    for inventory in inventories:
        fixed_tickets = int(schedules[inventory].sum())
        ratio = fixed_tickets / primary[inventory] if primary[inventory] else None
        rows.append((inventory, counts[inventory], primary[inventory], fixed_tickets, ratio))
        if ratio is not None:
            ratios.append(ratio)
    write_csv(destination / 'allowances.csv', ('inventory', 'a0', 'primary_tickets', 'pre_replay_tickets', 'ticket_ratio'), rows)
    return {'zero_a0': sum(counts[inventory] == 0 for inventory in inventories),
            'ticket_ratio_median': median(ratios), 'undefined_ticket_ratios': len(inventories) - len(ratios)}


def run_study(destination):
    """Stop on archival mismatches before running the pre-replay allowance."""
    timings = {}
    started = perf_counter()
    reader, inventories, truth, verifiable, alerts, counts, schedules = prepare_inputs(destination.parent, destination)
    timings['input_verification_and_matching'] = perf_counter() - started

    started = perf_counter()
    runs = build_runs(inventories, truth, verifiable, None, alerts, reader, FIRST, LAST, primary_arms())
    prefix_arms = []
    for matcher in CORE_MATCHERS:
        prefix_arms.append(Arm(SCENARIO, matcher, 'Two-tier', 'dated', CAPACITY_PCT, 'FIFO'))
    prefix_runs = build_runs(inventories, truth, verifiable, None, alerts, reader, FIRST, LAST, prefix_arms)
    replay(reader, runs + prefix_runs, FIRST, LAST, 3, 9.0)
    part_a, coverage, checked_a = save_coverage(destination, 'primary', PRIMARY, runs, reader, inventories, yearly=True)
    checks = check_archives(destination.parent / 'decision_chain', inventories, coverage)
    _, prefix_coverage, checked_prefix = save_coverage(destination, 'fifo_prefix', 'fifo_prefix', prefix_runs, reader, inventories)
    checks['prefix_invariance'] = compare_prefix(inventories, coverage, prefix_coverage)
    checks['indicator_roundtrip'] = {PRIMARY: checked_a, 'fifo_prefix': checked_prefix}
    write_json(destination / 'checks.json', checks)
    allowance = write_allowances(destination, runs, inventories, counts, schedules)
    print('Part A archived coverage and terminal timing reproduced exactly', flush=True)
    del runs, prefix_runs, coverage, prefix_coverage
    timings['part_a_replay_and_equivalence'] = perf_counter() - started

    started = perf_counter()
    summaries = {'draws': DRAW_COUNT, 'seed': SEED, 'part_a': rankings_summary(part_a, inventories), 'allowance': allowance}
    del part_a
    timings['part_a_inference'] = perf_counter() - started

    started = perf_counter()
    runs = build_runs(inventories, truth, verifiable, None, alerts, reader, FIRST, LAST, fixed_arms(), ticket_schedules=schedules)
    replay(reader, runs, FIRST, LAST, 3, 9.0)
    part_b, _, checked_b = save_coverage(destination, 'pre_replay', FIXED, runs, reader, inventories)
    checks['indicator_roundtrip'][FIXED] = checked_b
    write_json(destination / 'checks.json', checks)
    del runs
    eligible = []
    for inventory in inventories:
        if counts[inventory]:
            eligible.append(inventory)
    summaries['part_b'] = factorial_summary(part_b, FIXED, eligible)
    timings['part_b_replay_and_inference'] = perf_counter() - started

    started = perf_counter()
    summaries['part_c'] = {}
    for family, members in ((PRIMARY, inventories), (FIXED, eligible)):
        indicators = read_indicators(destination / f'{family}_indicators.csv.gz', maximum_listing_lag=FOLLOW_UP)
        summaries['part_c'][family] = factorial_summary(indicators, family, members, follow_up=True)
    timings['part_c_inference'] = perf_counter() - started
    write_json(destination / 'summary.json', summaries)
    write_json(destination / 'timings.json', timings)


def main():
    """Run both schedules using only local release files and Git objects."""
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    job = {'started_utc': datetime.now(timezone.utc).isoformat()}
    write_json(DESTINATION / 'job.json', job)
    run_study(DESTINATION)
    job['completed_utc'] = datetime.now(timezone.utc).isoformat()
    write_json(DESTINATION / 'job.json', job)


if __name__ == '__main__':
    main()
