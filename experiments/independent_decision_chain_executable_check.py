"""Independently check the reported medians from saved CVE indicators."""
from collections import defaultdict
import csv
from datetime import date
import gzip
import json
from pathlib import Path
from statistics import median
from time import perf_counter

DESTINATION = Path('results/decision_chain_executable_rankings')
POLICIES = ('FIFO', 'Newest-first', 'CVSS-any', 'EPSS', 'LEV', 'SSVC-then-EPSS', 'Two-tier')
FACTORIAL_POLICIES = ('Two-tier', 'CVSS-any')


def read_cases(path):
    """Index each arm's binary cases for the overall and 60-day endpoints."""
    cases = defaultdict(dict)
    short_cases = defaultdict(dict)
    with gzip.open(path, 'rt', newline='') as handle:
        for row in csv.DictReader(handle):
            key = (row['inventory'], row['arm'])
            identifier = row['cve']
            hit = int(row['covered'])
            lag = (date.fromisoformat(row['listing_date']) - date.fromisoformat(row['publication_date'])).days
            if identifier in cases[key] or hit not in (0, 1) or lag <= 0:
                raise ValueError(f'Invalid indicator for {key}, {identifier}')
            cases[key][identifier] = hit
            if lag <= 60:
                short_cases[key][identifier] = hit
    return cases, short_cases


def paired_rows(cases, inventories, arms):
    """Yield counts for each inventory with an aligned nonempty denominator."""
    for inventory in inventories:
        reference = cases.get((inventory, arms[0]), {})
        hits = []
        for arm in arms:
            arm_cases = cases.get((inventory, arm), {})
            if arm_cases.keys() != reference.keys():
                raise ValueError(f'Different paired CVEs for {inventory}, {arm}')
            hits.append(sum(arm_cases.values()))
        if reference:
            yield hits, len(reference)


def ranking_medians(cases, inventories):
    medians = {}
    for policy, clock in (*zip(POLICIES, ('dated',) * len(POLICIES)), ('Two-tier', 'snapshot')):
        label = f'{policy}/{clock}'
        matches = ('either', 'terminal', 'snapshot')
        arms = tuple(map(f'{{}}/{label}'.format, matches))
        fractions = defaultdict(list)
        for (dated, terminal, oracle), denominator in paired_rows(cases, inventories, arms):
            for matcher, hits in zip(matches, (dated, terminal, oracle), strict=True):
                fractions[matcher].append(hits / denominator)
            fractions['m_term'].append((terminal - dated) / denominator)
        for metric, values in fractions.items():
            medians[f'{label}/{metric}'] = median(values)
    return medians


def total_medians(cases, inventories):
    medians = {}
    for policy in FACTORIAL_POLICIES:
        arms = (f'either/{policy}/dated', f'snapshot/{policy}/snapshot')
        medians[f'{policy}:total'] = median(
            (snapshot - dated) / denominator
            for (dated, snapshot), denominator in paired_rows(cases, inventories, arms)
        )
    return medians


def check_medians(destination):
    """Require exact equality of the three prescribed sets of point estimates."""
    with (destination / 'allowances.csv').open(newline='') as handle:
        allowances = list(csv.DictReader(handle))
    inventories = []
    positive_a0 = []
    for row in allowances:
        inventories.append(row['inventory'])
        if int(row['a0']) > 0:
            positive_a0.append(row['inventory'])
    primary_cases, primary_short_cases = read_cases(destination / 'primary_indicators.csv.gz')
    pre_replay_cases, _ = read_cases(destination / 'pre_replay_indicators.csv.gz')
    medians = {'part_a': ranking_medians(primary_cases, inventories),
               'part_b': total_medians(pre_replay_cases, positive_a0),
               'part_c_primary': total_medians(primary_short_cases, inventories)}
    summary = json.loads((destination / 'summary.json').read_text())
    metrics = {'part_a': summary['part_a']['metrics'], 'part_b': summary['part_b']['metrics'],
               'part_c_primary': summary['part_c']['primary']['metrics']}
    for part, estimates in medians.items():
        for name, estimate in estimates.items():
            expected = metrics[part][name]['median']
            if estimate != expected:
                raise ValueError(f'{part} {name}: independent median {estimate} != {expected}')
    return medians


def main():
    started = perf_counter()
    medians = check_medians(DESTINATION)
    record = {'passed': True, 'medians': medians, 'elapsed_seconds': perf_counter() - started}
    (DESTINATION / 'independent_check.json').write_text(json.dumps(record, indent=2, allow_nan=False) + '\n')
    print('All independent medians agree exactly', flush=True)


if __name__ == '__main__':
    main()
