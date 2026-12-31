"""Pilot timing, archival equivalence, and addressable D1 indicators."""
from collections import Counter
import csv
from datetime import date
import gzip
from time import perf_counter

import numpy as np

from experiments.cvss_two_tier_diagnostics import saved_inventory_measurements
from experiments.cvss_two_tier_gate import inventory_aligned_outcomes
from experiments.decision_chain_inputs import LAST
from experiments.decision_chain_outcomes import YEARS, publication_cohorts
from experiments.decision_chain_robustness import expected_rows
from experiments.decision_chain_robustness_measurements import check_outcome_rows
from experiments.revision_inputs import OUTPUT, RANKINGS
from experiments.tie_and_scorer_sensitivity import BASELINES, CONTROLS, SCORED, SEEDS, random_ranks, replay_batch
from vulnasof.evaluation.outcomes import per_cve_outcomes
from vulnasof.signals.files import write_json

DESIGNS = ('inventory', 'catalogue')
FIELDS = ('inventory', 'arm', 'tie_rule', 'seed', 'cve', 'publication_date', 'listing_date', 'covered')


def run_both(state, inventory_policies, catalogue_policies, permutations, phase):
    inventory, queues, catalogue, _, capacities, _, timings = state
    results = {}
    print(f'{phase}, inventory', flush=True)
    results['inventory'], timings[phase + '_inventory'] = replay_batch(
        inventory, inventory_policies, permutations, templates=queues)
    print(f'{phase}, catalogue', flush=True)
    results['catalogue'], timings[phase + '_catalogue'] = replay_batch(
        catalogue, catalogue_policies, permutations, capacities=capacities)
    write_json(OUTPUT / 'timings.json', timings)
    return results


def pilot(state):
    """One measured baseline per design, then three shared passes and 112 arms in total."""
    policies = {('newest', None): ('CVSS-any',)}
    results = run_both(state, policies, policies, {}, 'pilot')
    timings = state[-1]
    arms = (2 + len(SEEDS)) * len(SCORED) + len(CONTROLS)
    estimate = timings['inputs_and_matching']
    for name in DESIGNS:
        measurement = timings['pilot_' + name]
        estimate += 3 * measurement['shared'] + arms * (measurement['elapsed'] - measurement['shared'])
    # Allow for alternative keys, exports, the two bootstraps, D3, D4 and the test suite.
    projection = {'arms_per_design': arms, 'passes_per_design': 3, 'setup_and_replay_seconds': estimate,
                  'margin': 0.25, 'additional_seconds': 600, 'projected_seconds': 1.25 * estimate + 600,
                  'limit_seconds': 5 * 3600}
    write_json(OUTPUT / 'projection.json', projection)
    print('Pilot timings', timings, 'projection', projection, flush=True)
    if projection['projected_seconds'] > projection['limit_seconds']:
        raise RuntimeError('Projected runtime exceeds five hours')
    return results


def inventory_flags(reader, run):
    published = reader.catalog['published'][run.columns]
    outcomes = per_cve_outcomes(run.remediation, reader.listings[run.columns], published, LAST)
    return run.is_affected & outcomes.addressable, outcomes.preempted


def catalogue_flags(reader, run):
    outcomes = inventory_aligned_outcomes(run.remediation_days, reader.catalog['published'], reader.listings)
    return outcomes.addressable, outcomes.preempted


def check_inventory(reader, arms):
    names = []
    for name in BASELINES:
        names.append(f'either/{name}/dated')
    flags, tickets = saved_inventory_measurements(RANKINGS, names)
    counts = Counter()
    coverage = {}
    families = {}
    distinct = set()
    for arm in arms:
        pairs = 0
        for run in arm.runs:
            families[run.inventory] = ('primary', run.inventory)
            key = run.inventory, run.arm.name
            addressable, hits = inventory_flags(reader, run)
            actual = {}
            for index in np.flatnonzero(addressable):
                actual[str(reader.catalog['identifiers'][run.columns[index]])] = int(hits[index])
            if actual != flags.pop(key, {}) or int(run.tickets.sum()) != tickets[run.inventory]:
                raise ValueError(f'Archived pair flags or allowances differ for {key}')
            pairs += len(actual)
            distinct.update(actual)
            counts[arm.policy] += sum(actual.values())
            dates = reader.catalog['published'][run.columns]
            for year, mask in publication_cohorts(dates, addressable).items():
                n = int(mask.sum())
                covered = int(np.count_nonzero(mask & hits))
                coverage['primary', *key, year] = (n, covered, covered / n if n else None)
        if pairs != 6261:
            raise ValueError(f'{arm.policy} has {pairs} addressable pairs')
    if flags or len(families) != 200 or len(distinct) != 167 or set(counts) != set(BASELINES):
        raise ValueError('Incomplete inventory reproduction')
    expected = expected_rows(families, names, ('all', *YEARS))
    cells = check_outcome_rows(RANKINGS / 'primary_outcomes.csv', coverage, expected, allowed_arms=names)
    return {'covered': dict(counts), 'pairs': pairs, 'distinct': len(distinct), 'cells': cells,
            'pair_flags_checked': pairs * len(arms), 'allowances': len(families)}


def check_catalogue(reader, arms, saved):
    checks = {}
    for arm in arms:
        run, = arm.runs
        addressable, hits = catalogue_flags(reader, run)
        total = int(addressable.sum())
        count = int(hits.sum())
        if not np.array_equal(saved[arm.policy], run.remediation_days):
            raise ValueError(f'Continuous schedule differs for {arm.policy}')
        if total != 377:
            raise ValueError(f'Continuous denominator is {total}')
        checks[arm.policy] = {'covered': count, 'addressable': total, 'coverage': f'{count / total:.2%}'}
    if checks['CVSS-any']['coverage'] != '44.03%' or checks['Two-tier']['coverage'] != '49.07%':
        raise ValueError(f'Continuous coverage differs: {checks}')
    return checks


def reproduce(state, results):
    inventory, _, catalogue, saved, _, _, timings = state
    remaining = run_both(state, {('newest', None): BASELINES[1:]}, {('newest', None): ('Two-tier',)},
                         {}, 'reproduction')
    for design in DESIGNS:
        results[design].extend(remaining[design])
    start = perf_counter()
    checks = {'inventory': check_inventory(inventory, results['inventory']),
              'catalogue': check_catalogue(catalogue, results['catalogue'], saved)}
    timings['reproduction_checks'] = perf_counter() - start
    write_json(OUTPUT / 'checks.json', checks)
    print('Reproduction passed', checks, flush=True)
    return checks


def indicators(reader, design, arms):
    for arm in arms:
        for run in arm.runs:
            if design == 'inventory':
                addressable, hits = inventory_flags(reader, run)
                inventory = run.inventory
                columns = run.columns[addressable]
            else:
                addressable, hits = catalogue_flags(reader, run)
                inventory = ''
                columns = np.flatnonzero(addressable)
            for col, hit in zip(columns, hits[addressable], strict=True):
                publication = date.fromordinal(int(reader.catalog['published'][col]))
                listing = date.fromordinal(int(reader.listings[col]))
                yield (inventory, arm.policy, arm.rule, arm.seed, reader.catalog['identifiers'][col],
                       publication.isoformat(), listing.isoformat(), int(hit))


def finish_replay(state, results):
    inventory, _, catalogue, _, _, _, timings = state
    permutations = {}
    inventory_policies = {('newest', None): ('CVSS-NIST', 'CVSS-CNA'), ('oldest', None): SCORED}
    for seed in SEEDS:
        permutations[seed] = random_ranks(len(inventory.listings), seed)
        inventory_policies['random', seed] = SCORED
    catalogue_policies = inventory_policies.copy()
    catalogue_policies['newest', None] = ('CVSS-NIST', 'CVSS-CNA', 'EPSS', *CONTROLS)
    additions = run_both(state, inventory_policies, catalogue_policies, permutations, 'additional')
    start = perf_counter()
    tickets = []
    for design, reader in zip(DESIGNS, (inventory, catalogue), strict=True):
        results[design].extend(additions[design])
        with gzip.open(OUTPUT / f'{design}_indicators.csv.gz', 'xt', newline='', compresslevel=3) as handle:
            writer = csv.writer(handle)
            writer.writerow(FIELDS)
            writer.writerows(indicators(reader, design, results[design]))
        for arm in results[design]:
            tickets.append({'design': design, 'arm': arm.policy, 'tie_rule': arm.rule, 'seed': arm.seed,
                            'spent': arm.tickets.spent, 'tie_decided': arm.tickets.decided, 'share': arm.tickets.share})
    write_json(OUTPUT / 'tickets.json', tickets)
    timings['export'] = perf_counter() - start
    write_json(OUTPUT / 'timings.json', timings)
    print('Indicators exported', flush=True)


def run_replay(state):
    results = pilot(state)
    checks = reproduce(state, results)
    finish_replay(state, results)
    return checks
