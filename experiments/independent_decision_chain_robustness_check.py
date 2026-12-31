"""Verify medians and resample weeks using the saved indicators and standard library only."""
import argparse
from collections import Counter, defaultdict
import csv
import gzip
import json
import math
from pathlib import Path
from random import Random
from statistics import median
from time import perf_counter

POLICIES = ('Two-tier', 'CVSS-any')
DRAW_COUNT = 1000
SEED = 20261123


def read_weekly_indicators(path, family):
    """Sum independent denominator and hit pairs by inventory, arm and week."""
    inventory_weeks = defaultdict(lambda: defaultdict(Counter))
    with gzip.open(path, 'rt', newline='') as handle:
        for row in csv.DictReader(handle):
            if row['family'] == family:
                key = (row['inventory'], row['arm'])
                week = row['publication_week']
                inventory_weeks[key]['denominator'][week] += 1
                inventory_weeks[key]['preempted'][week] += int(row['covered'])
    return inventory_weeks


def arm_medians(inventory_weeks):
    """Calculate the coverage median of every arm across addressable inventories."""
    by_arm = defaultdict(list)
    for (_, arm), weeks in inventory_weeks.items():
        by_arm[arm].append(sum(weeks['preempted'].values()) / sum(weeks['denominator'].values()))
    medians = {}
    for arm, values in by_arm.items():
        medians[arm] = median(values)
    return medians


def total_by_week(inventory_weeks, policy):
    """Pair preempted counts under dated/dated and snapshot/snapshot by week."""
    inventory_totals = {}
    dated_arm = f'either/{policy}/dated'
    snapshot_arm = f'snapshot/{policy}/snapshot'
    for (inventory, arm), dated in inventory_weeks.items():
        if arm != dated_arm:
            continue
        snapshot = inventory_weeks[(inventory, snapshot_arm)]
        if dated['denominator'] != snapshot['denominator']:
            raise ValueError(f'Independent denominator mismatch for {inventory}, {policy}')
        differences = {}
        for week in dated['denominator']:
            differences[week] = snapshot['preempted'][week] - dated['preempted'][week]
        inventory_totals[inventory] = (dated['denominator'], differences)
    return inventory_totals


def median_total(inventory_totals, inventory_sample, week_weights):
    """Take the median paired total, with a missing denominator dropping that entry."""
    totals = []
    for inventory in inventory_sample:
        if inventory not in inventory_totals:
            continue
        denominator, differences = inventory_totals[inventory]
        cases = sum(count * week_weights[week] for week, count in denominator.items())
        if cases:
            hits = sum(count * week_weights[week] for week, count in differences.items())
            totals.append(hits / cases)
    return median(totals)


def week_population(inventory_totals):
    """Return sorted publication weeks observed among addressable primary cases."""
    weeks = set()
    for denominator, _ in inventory_totals.values():
        weeks.update(denominator)
    return sorted(weeks)


def quantile(sorted_estimates, probability):
    """Compute a linearly interpolated sample percentile."""
    position = (len(sorted_estimates) - 1) * probability
    lower = math.floor(position)
    upper = math.ceil(position)
    return sorted_estimates[lower] + (position - lower) * (sorted_estimates[upper] - sorted_estimates[lower])


def independently_bootstrap(totals_by_policy, inventory_names, weeks):
    """Resample inventory IDs and shared weeks with an independently seeded generator."""
    generator = Random(SEED)
    estimates = defaultdict(list)
    for _ in range(DRAW_COUNT):
        inventory_sample = generator.choices(inventory_names, k=len(inventory_names))
        week_weights = Counter(generator.choices(weeks, k=len(weeks)))
        for policy, totals in totals_by_policy.items():
            estimates[policy].append(median_total(totals, inventory_sample, week_weights))
    intervals = {}
    for policy, draws in estimates.items():
        draws.sort()
        intervals[policy] = [quantile(draws, 0.025), quantile(draws, 0.975)]
    return intervals


def check_study(destination):
    """Check the point estimates and return independently computed sanity intervals."""
    primary = read_weekly_indicators(destination / 'indicators.csv.gz', 'primary')
    size_20 = read_weekly_indicators(destination / 'sensitivity_indicators.csv.gz', 'size_20')
    primary_summary = json.loads((destination / 'primary_summary.json').read_text())
    sensitivity_summary = json.loads((destination / 'sensitivity_summary.json').read_text())
    inventories = []
    for index in range(200):
        inventories.append(f'sampled_{index:03d}')

    primary_medians = arm_medians(primary)
    expected_arms = set()
    size_20_medians = {}
    totals_by_policy = {}
    for policy in POLICIES:
        for name, summary in primary_summary['policies'][policy]['metrics'].items():
            if '/' in name:
                expected_arms.add(name)
                if primary_medians[name] != summary['median']:
                    raise ValueError(f'Independent primary arm median differs for {name}')
        totals_by_policy[policy] = total_by_week(primary, policy)
        totals = total_by_week(size_20, policy)
        weeks = week_population(totals)
        size_20_medians[policy] = median_total(totals, inventories, Counter(weeks))
        if size_20_medians[policy] != sensitivity_summary['size_20'][policy]['metrics']['total']['median']:
            raise ValueError(f'Independent size-20 total median differs for {policy}')
    if primary_medians.keys() != expected_arms or len(expected_arms) != 12:
        raise ValueError('Independent check expected 12 primary arm medians')

    weeks = week_population(totals_by_policy[POLICIES[0]])
    if len(weeks) != primary_summary['weeks'] or weeks != week_population(totals_by_policy[POLICIES[1]]):
        raise ValueError('Independent bootstrap week frame differs')
    intervals = independently_bootstrap(totals_by_policy, inventories, weeks)
    return {
        'primary_arm_medians': primary_medians,
        'size_20_median_total': size_20_medians,
        'median_total_intervals_95': intervals,
        'draws': DRAW_COUNT,
        'seed': SEED,
    }


def main():
    """Save the check results with the archived timing and print the fresh timing."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='Directory holding the regenerated artifacts')
    parser.add_argument('--archive', type=Path, required=True, help='Directory holding the archived timing')
    args = parser.parse_args()
    if args.output.resolve() == args.archive.resolve():
        parser.error('--output and --archive must be different directories')

    started = perf_counter()
    checks = check_study(args.output)
    seconds = perf_counter() - started
    archived_check = json.loads((args.archive / 'independent_check.json').read_text())
    checks['elapsed_seconds'] = archived_check['elapsed_seconds']
    (args.output / 'independent_check.json').write_text(json.dumps(checks, indent=2, allow_nan=False) + '\n')
    print('Independent script exactly reproduced the 12 primary arm medians and both size-20 median totals',
          flush=True)
    print(f'independent_check_seconds={seconds:.6f}', flush=True)


if __name__ == '__main__':
    main()
