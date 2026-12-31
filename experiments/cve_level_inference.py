"""Exploratory CVE-cluster inference from the archived 15% primary indicators."""
import csv
import json

import numpy as np

from experiments.decision_chain_executable_inference import DRAW_COUNT, PRIMARY, percentile_interval
from experiments.decision_chain_inputs import INVENTORY_COUNT, verify_file
from experiments.decision_chain_robustness_inference import arm_names
from experiments.decision_chain_robustness_measurements import read_indicators
from experiments.revision_round4 import INDICATORS, OUTPUT as ROUND4, RESULTS
from experiments.revision_round4_delay import ARMS, CONTRASTS, ROBUSTNESS
from vulnasof.signals.files import write_csv


OUTPUT = RESULTS / 'cve_level_inference_v1'
SEED = 20261224
EFFECTS = ('total', 'field_timing_r_dated', 'field_timing_r_snapshot', 'interaction_terminal')
ESTIMANDS = ('median', 'pooled')
CVSS_ARMS = arm_names('CVSS-any', include_terminal=True)


def cve_counts(indicators, arms):
    """Align the denominator and binary hits by inventory and distinct CVE across all arms."""
    inventories = set()
    identifiers = set()
    for (family, inventory, arm), cases in indicators.items():
        if family == PRIMARY and arm in arms:
            inventories.add(inventory)
            identifiers.update(cases)
    cves = sorted(identifiers)
    positions = dict(zip(cves, range(len(cves)), strict=True))
    pairs = np.zeros((len(inventories), len(cves)), dtype=np.int64)
    hits = np.zeros((len(inventories), len(arms), len(cves)), dtype=np.int64)
    for index, inventory in enumerate(sorted(inventories)):
        reference = indicators.get((PRIMARY, inventory, arms[0]), {})
        for cve in reference:
            pairs[index, positions[cve]] = 1
        for column, arm in enumerate(arms):
            cases = indicators.get((PRIMARY, inventory, arm), {})
            if cases.keys() != reference.keys():
                raise ValueError(f'Addressable pairs differ for {inventory}, {arm}')
            for cve, (week, year, hit) in cases.items():
                if reference[cve][:2] != (week, year):
                    raise ValueError(f'Publication dates differ for {inventory}, {cve}')
                hits[index, column, positions[cve]] = hit
    return cves, pairs, hits


def paired_contrasts(indicators):
    """Only form contrasts whose nonzero terms are present in the primary archive."""
    available = set()
    for family, _, arm in indicators:
        if family == PRIMARY:
            available.add(arm)
    arms = []
    metrics = []
    coefficients = []
    for policy, requested in (('Two-tier', ARMS), ('CVSS-any', CVSS_ARMS)):
        for arm in requested:
            if arm in available:
                arms.append(arm)
        for effect in EFFECTS:
            terms = dict(zip(requested, CONTRASTS[effect], strict=True))
            if any(weight and arm not in available for arm, weight in terms.items()):
                continue
            metrics.append((policy, effect))
            coefficients.append(terms)
    cves, pairs, hits = cve_counts(indicators, arms)
    matrix = np.zeros((len(metrics), len(arms)), dtype=np.int64)
    for row, terms in enumerate(coefficients):
        for column, arm in enumerate(arms):
            matrix[row, column] = terms.get(arm, 0)
    return cves, pairs, metrics, matrix @ hits


def estimate(pairs, differences, weights):
    """Apply one CVE multiplicity vector to all pairs, including uncovered pairs."""
    counts = pairs @ weights
    eligible = counts > 0
    if not eligible.any():
        raise ValueError('No addressable pair remains')
    totals = differences @ weights
    medians = np.median(totals[eligible] / counts[eligible, None], axis=0)
    pooled = totals.sum(axis=0) / counts.sum()
    return np.stack((medians, pooled)), int(eligible.sum())


def archive_comparisons():
    """Use the terminal interaction at zero delay, distinct from the oracle interaction."""
    comparisons = {}
    with (ROUND4 / 'P3/delay.csv').open(newline='') as handle:
        for row in csv.DictReader(handle):
            if row['delay_days'] == '0' and row['effect'] in EFFECTS:
                comparisons['Two-tier', row['effect']] = (
                    float(row['median_pp']), float(row['lower_95_pp']), float(row['upper_95_pp']))
    with (ROBUSTNESS / 'intervals.csv').open(newline='') as handle:
        for row in csv.DictReader(handle):
            if row['policy'] == 'CVSS-any' and row['metric'] in ('total', 'field_timing_r_dated'):
                comparisons['CVSS-any', row['metric']] = (
                    100 * float(row['median']), 100 * float(row['lower_95']), 100 * float(row['upper_95']))
    return comparisons


def check_medians(metrics, medians, comparisons):
    """Stop before any resampling on either a full-precision or a headline mismatch."""
    if set(metrics) != comparisons.keys():
        raise ValueError('The supported contrasts differ from the archived comparisons')
    for metric, median in zip(metrics, medians, strict=True):
        if 100 * median != comparisons[metric][0]:
            raise ValueError(f'Archived median differs for {metric}: {100 * median} pp')
    for effect, expected in zip(EFFECTS, (52.4, 3.1, 21.8, 19.0), strict=True):
        if round(comparisons['Two-tier', effect][0], 1) != expected:
            raise ValueError(f'Two-tier headline differs for {effect}')


def verified_inputs():
    pins = json.loads((ROUND4 / 'inputs.json').read_text())
    verify_file(INDICATORS, pins[str(INDICATORS)])
    cves, pairs, metrics, differences = paired_contrasts(read_indicators(INDICATORS))
    points, size = estimate(pairs, differences, np.ones(len(cves), dtype=np.int64))
    if pairs.shape != (INVENTORY_COUNT, 167) or size != INVENTORY_COUNT or pairs.sum() != 6261:
        raise ValueError('Unexpected primary inventory or addressable CVE roster')
    comparisons = archive_comparisons()
    check_medians(metrics, points[0], comparisons)
    return cves, pairs, metrics, differences, points, comparisons


def cluster_bootstrap(pairs, differences, draws, seed):
    """Draw distinct CVE IDs uniformly with replacement, holding the inventories fixed."""
    generator = np.random.default_rng(seed)
    count = pairs.shape[1]
    estimates = np.empty((draws, len(ESTIMANDS), differences.shape[1]))
    sizes = np.empty(draws, dtype=np.int64)
    for index in range(draws):
        sampled = generator.integers(count, size=count)
        weights = np.bincount(sampled, minlength=count)
        estimates[index], sizes[index] = estimate(pairs, differences, weights)
    return estimates, sizes


def leave_one_out(pairs, differences):
    """Remove all occurrences of one CVE at a time, preserving all other multiplicities."""
    count = pairs.shape[1]
    weights = np.ones(count, dtype=np.int64)
    estimates = np.empty((count, len(ESTIMANDS), differences.shape[1]))
    for index in range(count):
        weights[index] = 0
        estimates[index], _ = estimate(pairs, differences, weights)
        weights[index] = 1
    return estimates


def concentration(pair_counts):
    largest = np.sort(pair_counts)[-10:].sum()
    total = pair_counts.sum()
    return (len(pair_counts), total, pair_counts.min(), np.median(pair_counts), pair_counts.max(),
            largest, largest / total)


def bootstrap_rows(metrics, points, comparisons, draws, sizes, inventory_count, seed):
    lower, upper = percentile_interval(draws)
    dropped = np.count_nonzero(sizes < inventory_count)
    rows = []
    for column, metric in enumerate(metrics):
        for index, estimand in enumerate(ESTIMANDS):
            values = draws[:, index, column]
            positive = np.count_nonzero(values > 0)
            zero = np.count_nonzero(values == 0)
            negative = np.count_nonzero(values < 0)
            interval = comparisons[metric][1:] if estimand == 'median' else ('', '')
            rows.append((*metric, estimand, 100 * points[index, column], 100 * lower[index][column],
                         100 * upper[index][column], positive, zero, negative, positive / len(draws),
                         len(draws), seed, dropped, sizes.min(), *interval))
    return rows


def omission_rows(cves, pair_counts, metrics, estimates):
    """Retain all ties in the detail file and show the first sorted CVE in the summary."""
    summary = []
    detail = []
    for column, metric in enumerate(metrics):
        for index, estimand in enumerate(ESTIMANDS):
            values = estimates[:, index, column]
            extremes = []
            for position in (values.argmin(), values.argmax()):
                ties = np.count_nonzero(values == values[position])
                extremes.extend((100 * values[position], cves[position], pair_counts[position], ties))
            summary.append((*metric, estimand, *extremes))
            for cve, count, value in zip(cves, pair_counts, values, strict=True):
                detail.append((*metric, estimand, cve, count, 100 * value))
    return summary, detail


def main():
    cves, pairs, metrics, differences, points, comparisons = verified_inputs()
    print('Full-data medians match the archive (pp):', 100 * points[0], flush=True)
    draws, sizes = cluster_bootstrap(pairs, differences, DRAW_COUNT, SEED)
    bootstrap = bootstrap_rows(metrics, points, comparisons, draws, sizes, len(pairs), SEED)
    pair_counts = pairs.sum(axis=0)
    omissions, detail = omission_rows(cves, pair_counts, metrics, leave_one_out(pairs, differences))
    OUTPUT.mkdir(exist_ok=True)
    keys = ('policy', 'effect', 'estimand')
    write_csv(OUTPUT / 'bootstrap.csv', (*keys, 'estimate_pp', 'lower_95_pp', 'upper_95_pp', 'positive_draws',
                                        'zero_draws', 'negative_draws', 'positive_share', 'draws', 'seed',
                                        'draws_dropping_inventories',
                                        'minimum_inventories', 'inventory_week_lower_95_pp',
                                        'inventory_week_upper_95_pp'), bootstrap)
    write_csv(OUTPUT / 'leave_one_out.csv', (*keys, 'min_pp', 'min_cve', 'min_pairs', 'min_ties',
                                            'max_pp', 'max_cve', 'max_pairs', 'max_ties'), omissions)
    write_csv(OUTPUT / 'omissions.csv', (*keys, 'omitted_cve', 'omitted_pairs', 'estimate_pp'), detail)
    write_csv(OUTPUT / 'concentration.csv', ('cves', 'pairs', 'min_pairs', 'median_pairs', 'max_pairs',
                                            'top_ten_pairs', 'top_ten_share'), [concentration(pair_counts)])


if __name__ == '__main__':
    main()
