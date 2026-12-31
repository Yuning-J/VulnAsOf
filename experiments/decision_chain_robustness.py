"""Execute the fixed coverage replays using the repository's offline matcher and ranker."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
from time import perf_counter

import numpy as np

from experiments.check_products import point_groups
from experiments.decision_chain_inputs import (
    DESIGNS, FIRST, INVENTORY_COUNT, LAST, RELEASE_PIN, SEED, cohort_columns, count_year_end_products,
    draw_family, draw_primary_inventories, inventory_index, project_truth, verify_file,
)
from experiments.decision_chain_matching import first_inventory_alerts, terminal_inventory_matches
from experiments.decision_chain_outcomes import YEARS
from experiments.decision_chain_replay import Arm, build_runs, eligible_snapshot_entries, replay
from experiments.decision_chain_robustness_inference import (
    CLOCKS, CORE_MATCHERS, POLICIES, arm_names, metric_coefficients, summarize_family, week_counts,
)
from experiments.decision_chain_robustness_measurements import (
    check_outcome_rows, read_indicators, reconstruct_coverage, write_measurements,
)
from experiments.decision_chain_terminal_inputs import load_terminal_inputs
from experiments.matching_inputs import read_records
from vulnasof.evaluation.bootstrap import two_stage_inventory_bootstrap
from vulnasof.signals.files import sha256_file, write_csv, write_json
from vulnasof.signals.reader import SignalReader

PRIMARY = 'primary'
CAPACITY = 'capacity_20'
DRAW_COUNT = 10_000


def prepare_inventories(reader, release, archived_groups, destination):
    """Verify the primary drawing and generate the six fixed 15% sensitivity families."""
    publications = reader.catalog['published']
    configurations = release / 'configurations.jsonl'
    products, vendors, diagnostics = count_year_end_products(publications, point_groups(configurations))
    sampled, sampling = draw_primary_inventories(products, vendors, diagnostics)
    if archived_groups['sampled'] != json.loads(json.dumps(sampled)):
        raise ValueError('Original sampler differs from the archived inventory draws')
    draws = {}
    for design in DESIGNS:
        draws[design.name] = draw_family(design, products, vendors, INVENTORY_COUNT, SEED)
    families = {PRIMARY: sampled, 'named': archived_groups['named'], **draws, CAPACITY: sampled}
    write_json(destination / 'inventories.json', {'sampling': sampling, 'families': families})
    return families, draws


def make_arms(capacity, include_terminal):
    """Create both policies under each requested matcher and score clock."""
    arms = []
    matchers = CORE_MATCHERS + ('terminal',) if include_terminal else CORE_MATCHERS
    for policy in POLICIES:
        for matcher in matchers:
            for clock in CLOCKS:
                arms.append(Arm('robustness', matcher, policy, clock, capacity))
    return arms


def expected_rows(families_by_inventory, arms, years):
    """Generate all prescribed outcome keys, including zero-addressable cells."""
    keys = set()
    for family, inventory in families_by_inventory.values():
        for arm in arms:
            for year in years:
                keys.add((family, inventory, arm, str(year)))
    return keys


def run_primary(reader, families, primary_names, truth, verifiable, alerts, destination, chain):
    """Replay the archival comparison and verify all requested coverage cells exactly."""
    primary_inventories = {**families[PRIMARY], **families['named']}
    runs = build_runs(primary_inventories, truth, verifiable, None, alerts, reader,
                      FIRST, LAST, make_arms(15, include_terminal=True))
    replay(reader, runs, FIRST, LAST, 3, 9.0)
    indicators_path = destination / 'indicators.csv.gz'
    outcomes_path = destination / 'outcomes.csv'
    write_measurements(indicators_path, outcomes_path, runs, reader, primary_names, LAST, yearly=True)
    indicators = read_indicators(indicators_path)
    coverage = reconstruct_coverage(indicators)
    years = ('all', *YEARS)
    core_arms = arm_names(POLICIES[0], False) + arm_names(POLICIES[1], False)
    terminal_arms = arm_names(POLICIES[0], True)[-2:]
    all_arms = core_arms + terminal_arms + arm_names(POLICIES[1], True)[-2:]
    new_expected = expected_rows(primary_names, all_arms, years)
    if coverage.keys() - new_expected:
        raise ValueError('Primary indicators contain unexpected coverage cells')
    archive_names = dict.fromkeys(primary_names)
    for inventory in archive_names:
        archive_names[inventory] = (PRIMARY, inventory)
    chain_outcomes = chain / 'outcomes.csv'
    terminal_outcomes = chain / 'terminal_matcher' / 'outcomes.csv'
    archive_coverage = {}
    for (_, inventory, arm, year), counts in coverage.items():
        archive_coverage[(PRIMARY, inventory, arm, year)] = counts
    checks = {
        'archived_core_and_cvss_cells': check_outcome_rows(
            chain_outcomes, archive_coverage, expected_rows(archive_names, core_arms, years),
            archived_family=PRIMARY, allowed_arms=core_arms, allowed_scenarios=('primary', 'ranking'),
        ),
        'archived_terminal_two_tier_cells': check_outcome_rows(
            terminal_outcomes, archive_coverage, expected_rows(archive_names, terminal_arms, ('all',)),
            archived_family=PRIMARY, allowed_arms=terminal_arms,
        ),
        'new_part_a_cells': check_outcome_rows(outcomes_path, coverage, new_expected),
        'archived_core_outcomes_sha256': sha256_file(chain_outcomes),
        'archived_terminal_outcomes_sha256': sha256_file(terminal_outcomes),
        'part_a_indicators': sum(len(cases) for cases in indicators.values()),
    }
    write_json(destination / 'equivalence.json', checks)
    print('Indicators exactly reproduced all archived core, CVSS-only and terminal reference cells', flush=True)
    return indicators, checks


def analyze_primary(indicators, inventories, destination):
    """Generate paired interval estimates for both policies using shared draw indices."""
    effect_names, coefficients = metric_coefficients(True)
    policy_metrics = {}
    all_numerators = []
    common_denominators = None
    for policy in POLICIES:
        arms = arm_names(policy, True)
        denominators, covered = week_counts(indicators, PRIMARY, inventories, arms)
        if common_denominators is None:
            common_denominators = denominators
        elif not np.array_equal(common_denominators, denominators):
            raise ValueError('Primary policies do not share the same bootstrap week counts')
        names = arms + effect_names
        numerators = coefficients @ covered
        policy_metrics[policy] = summarize_family(denominators, numerators, names)
        all_numerators.append(numerators)

    estimates, sizes = two_stage_inventory_bootstrap(
        common_denominators, np.concatenate(all_numerators, axis=1), DRAW_COUNT, SEED,
    )
    lower, upper = np.quantile(estimates, (0.025, 0.975), axis=0)
    fields = ('policy', 'metric', 'median', 'lower_95', 'upper_95')
    rows = []
    previous = 0
    for policy, summary in policy_metrics.items():
        metrics = summary['metrics']
        for index, (name, metric) in enumerate(metrics.items(), start=previous):
            rows.append((policy, name, metric['median'], lower[index], upper[index]))
        total_column = previous + list(metrics).index('total')
        summary['median_total_positive_draws'] = int(np.count_nonzero(estimates[:, total_column] > 0))
        summary['median_total_positive_share'] = summary['median_total_positive_draws'] / DRAW_COUNT
        previous += len(metrics)
    write_csv(destination / 'intervals.csv', fields, rows)
    write_json(destination / 'primary_summary.json', {
        'draws': DRAW_COUNT,
        'seed': SEED,
        'weeks': common_denominators.shape[1],
        'addressable_cases': int(common_denominators.sum()),
        'draws_with_dropped_inventory_entries': int(np.count_nonzero(sizes < len(inventories))),
        'minimum_inventory_entries_per_draw': int(sizes.min()),
        'policies': policy_metrics,
    })


def analyze_sensitivities(reader, families, new_inventories, new_names, truth, verifiable, alerts,
                          destination, checks):
    """Replay all descriptive families and the original sampled inventories at 20%."""
    core_arms = make_arms(15, include_terminal=False)
    runs = build_runs(new_inventories, truth, verifiable, None, alerts, reader, FIRST, LAST, core_arms)
    capacity_arms = make_arms(20, include_terminal=False)
    runs.extend(build_runs(families[CAPACITY], truth, verifiable, None, alerts, reader, FIRST, LAST, capacity_arms))
    names = dict(new_names)
    for inventory in families[CAPACITY]:
        names[inventory] = (CAPACITY, inventory)
    replay(reader, runs, FIRST, LAST, 3, 9.0)
    indicators_path = destination / 'sensitivity_indicators.csv.gz'
    outcomes_path = destination / 'sensitivity_outcomes.csv'
    write_measurements(indicators_path, outcomes_path, runs, reader, names, LAST, yearly=False)
    del runs
    indicators = read_indicators(indicators_path)
    coverage = reconstruct_coverage(indicators)
    core_names = list(map(lambda arm: arm.name, core_arms))
    expected = expected_rows(names, core_names, ('all',))
    actual = set()
    for key in coverage:
        if key[-1] == 'all':
            actual.add(key)
    if actual - expected:
        raise ValueError('Sensitivity indicators contain unexpected coverage cells')
    checks['new_part_b_cells'] = check_outcome_rows(outcomes_path, coverage, expected)
    checks['part_b_indicators'] = sum(len(cases) for cases in indicators.values())
    write_json(destination / 'equivalence.json', checks)

    effect_names, coefficients = metric_coefficients(False)
    summary = {}
    for family, inventories in families.items():
        if family in (PRIMARY, 'named'):
            continue
        summary[family] = {}
        for policy in POLICIES:
            arms = arm_names(policy, False)
            denominators, covered = week_counts(indicators, family, inventories, arms)
            summary[family][policy] = summarize_family(denominators, coefficients @ covered, arms + effect_names)
    write_json(destination / 'sensitivity_summary.json', summary)


def run_study(results, destination):
    """Run the fixed design and return elapsed seconds for each stage."""
    chain = results / 'decision_chain'
    release = results / 'epss' / 'release'
    stage2 = results / 'stage2'
    timings = {}
    started = perf_counter()
    reader = SignalReader(release, RELEASE_PIN)
    if reader.manifest['schema_version'] != 7 or reader.manifest['last_day'] != LAST:
        raise ValueError('Unexpected release schema or final score day')
    print('Verified pinned schema-7 release', flush=True)
    cohort = cohort_columns(reader)
    records, dictionary, affected, groups, provenance = load_terminal_inputs(reader, stage2, chain, cohort)
    terminal_archive = json.loads((chain / 'terminal_matcher' / 'inputs.json').read_text())
    verify_file(chain / 'outcomes.csv', terminal_archive['baseline_files']['outcomes.csv'])
    families, draws = prepare_inventories(reader, release, groups, destination)

    primary_names = {}
    primary_inventories = {}
    for family in (PRIMARY, 'named'):
        for inventory, products in families[family].items():
            primary_names[inventory] = (family, inventory)
            primary_inventories[inventory] = products
    new_inventories = {}
    new_names = {}
    for family, inventories in draws.items():
        for inventory, products in inventories.items():
            key = f'{family}/{inventory}'
            new_names[key] = (family, inventory)
            new_inventories[key] = products
    owners = inventory_index({**primary_inventories, **new_inventories})
    truth, verifiable = project_truth(stage2 / 'final_truth.jsonl', cohort, owners)
    print('Prepared pinned inputs, inventory draws and truth sets', flush=True)
    alerts = first_inventory_alerts(records, cohort, dictionary, None, owners, LAST)
    print('Computed dated matching histories', flush=True)
    _, terminal_matches = terminal_inventory_matches(
        read_records(stage2 / 'records.jsonl'), cohort, affected, dictionary,
        inventory_index(primary_inventories), LAST,
    )
    terminal_entries = defaultdict(dict)
    for inventory in primary_inventories:
        terminal_entries[inventory] = eligible_snapshot_entries(reader, terminal_matches[inventory])
    alerts['terminal'] = terminal_entries
    write_json(destination / 'inputs.json', {**provenance, 'verified_release_files': reader.manifest['files'],
                                             'cohort_cves': len(cohort)})
    timings['prepare_seconds'] = perf_counter() - started
    print('Computed terminal matching histories', flush=True)

    started = perf_counter()
    indicators, checks = run_primary(reader, families, primary_names, truth, verifiable, alerts, destination, chain)
    timings['part_a_replay_and_equivalence_seconds'] = perf_counter() - started
    started = perf_counter()
    analyze_primary(indicators, families[PRIMARY], destination)
    timings['part_a_bootstrap_seconds'] = perf_counter() - started
    print(f'Completed {DRAW_COUNT:,} shared-week bootstrap draws', flush=True)

    started = perf_counter()
    analyze_sensitivities(reader, families, new_inventories, new_names, truth, verifiable,
                          {'either': alerts['either']}, destination, checks)
    timings['part_b_replay_and_analysis_seconds'] = perf_counter() - started
    print('Completed all seven descriptive sensitivity families', flush=True)
    return timings


def main():
    """Replay the fixed design into a new output directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--results', type=Path, default=Path('results'), help='Root containing the pinned inputs')
    parser.add_argument('--output', type=Path, required=True, help='New directory for the study artifacts')
    args = parser.parse_args()

    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    args.output.mkdir()
    for stage, seconds in run_study(args.results, args.output).items():
        print(f'{stage}={seconds:.6f}', flush=True)


if __name__ == '__main__':
    main()
