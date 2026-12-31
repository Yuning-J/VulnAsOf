"""Recompute core coverage from saved queues, selections and pinned truth."""
import argparse
from bisect import bisect_left
from collections import defaultdict
import csv
from dataclasses import dataclass, field
from datetime import date
import gzip
import json
from pathlib import Path
from statistics import median

import numpy as np

FIRST = date(2024, 1, 1).toordinal()
PUBLICATION_LAST = date(2026, 8, 27).toordinal()
LAST = date(2026, 10, 26).toordinal()
ARMS = ('either/Two-tier/dated', 'either/Two-tier/snapshot',
        'snapshot/Two-tier/dated', 'snapshot/Two-tier/snapshot')
TERMINAL_ARM = 'terminal/Two-tier/snapshot'


@dataclass
class QueueHistory:
    last_day: int = FIRST - 1
    first_seen: dict = field(default_factory=dict)
    remediation: dict = field(default_factory=dict)
    spent: int = 0


def load_truth(path, identifiers, published, inventories):
    """Collect intersections directly from the terminal vulnerable-triple archive."""
    columns = {}
    for column, identifier in enumerate(identifiers):
        if FIRST <= published[column] <= PUBLICATION_LAST:
            columns[identifier] = column
    owners = defaultdict(list)
    for name, triples in inventories.items():
        for triple in triples:
            owners[tuple(triple)].append(name)
    affected = defaultdict(set)
    verifiable = set()
    with path.open() as handle:
        for line in handle:
            identifier, triples = json.loads(line)
            if identifier not in columns:
                continue
            column = columns[identifier]
            if triples:
                verifiable.add(column)
            for triple in triples:
                for inventory in owners[tuple(triple)]:
                    affected[inventory].add(column)
    return affected, verifiable


def active(column, day, published, rejected, pauses):
    return (FIRST <= published[column] <= min(day, PUBLICATION_LAST)
            and (not rejected[column] or day < rejected[column])
            and not any(start <= day < stop for start, stop in pauses.get(column, ())))


def require(condition, message, inventory, arm, day):
    if not condition:
        raise ValueError(f'{message} for {inventory}, {arm}, day {day}')


def check_day(inventory, arm, day, tickets, queue, selected, history,
              truth, arrival_days, published, rejected, pauses):
    """Check queue persistence, exposure to status, and capacity using scalar logic."""
    require(day == history.last_day + 1, 'Missing or disordered audit day', inventory, arm, day)
    allowance = 15 * bisect_left(arrival_days, day) // 100
    prior = 15 * bisect_left(arrival_days, day - 1) // 100
    require(tickets == allowance - prior, 'Offered tickets differ', inventory, arm, day)
    queue_set, selected_set = set(queue), set(selected)
    require(len(queue_set) == len(queue) and len(selected_set) == len(selected),
            'Duplicate queue or selection column', inventory, arm, day)
    require(selected_set <= queue_set and len(selected) == min(tickets, len(queue)),
            'Selection not eligible or wrong size', inventory, arm, day)
    candidates = truth if arm.startswith('snapshot/') else history.first_seen
    carried_queue = set()
    for column in candidates:
        if column not in history.remediation and active(column, day, published, rejected, pauses):
            carried_queue.add(column)
    require(carried_queue <= queue_set, 'A previously queued eligible CVE disappeared', inventory, arm, day)
    if arm.startswith('snapshot/'):
        require(carried_queue == queue_set, 'Snapshot queue differs from eligible true publications', inventory, arm, day)
    for column in queue_set:
        require(column not in history.remediation and active(column, day, published, rejected, pauses),
                'Ineligible or remediated CVE was queued', inventory, arm, day)
        history.first_seen.setdefault(column, day)
    for column in selected:
        history.remediation[column] = day
    history.spent += len(selected)
    history.last_day = day


def coverage_counts(history, truth, verifiable, published, listings):
    """Measure coverage and miss/ticket partitions directly from audit events."""
    counts = dict.fromkeys(('addressable', 'preempted', 'matching_miss', 'ranking_or_capacity_miss',
                            'tickets_used', 'tickets_affected', 'tickets_false', 'tickets_unverifiable'), 0)
    for column in truth:
        listing = listings[column]
        if not published[column] < listing <= LAST:
            continue
        counts['addressable'] += 1
        if column in history.remediation and history.remediation[column] < listing:
            counts['preempted'] += 1
        elif history.first_seen.get(column, LAST + 1) < listing:
            counts['ranking_or_capacity_miss'] += 1
        else:
            counts['matching_miss'] += 1
    counts['tickets_used'] = history.spent
    for column in history.remediation:
        if column in truth:
            counts['tickets_affected'] += 1
        elif column in verifiable:
            counts['tickets_false'] += 1
        else:
            counts['tickets_unverifiable'] += 1
    return counts


def load_release(release):
    """Read the audit join keys, labels, and status gate directly from release files."""
    with np.load(release / 'catalog.npz', allow_pickle=False) as catalog:
        identifiers = catalog['identifiers'].tolist()
        published = catalog['published'].tolist()
    rejected = np.load(release / 'rejections.npy', allow_pickle=False).tolist()
    listings = np.load(release / 'kev.npy', allow_pickle=False).tolist()
    manifest = json.loads((release / 'manifest.json').read_text())
    pauses = defaultdict(list)
    for identifier, retired, resumed in manifest['snapshot']['rejection_pauses']:
        pauses[bisect_left(identifiers, identifier)].append((retired, resumed))
    return identifiers, published, listings, rejected, pauses


def check(destination, release, truth_path):
    """Check all audited core cells and return their independently read histories."""
    inventories = json.loads((destination / 'inventories.json').read_text())
    subset = dict(list(inventories['sampled'].items())[:5])
    subset.update(inventories['named'])
    identifiers, published, listings, rejected, pauses = load_release(release)
    truth, verifiable = load_truth(truth_path, identifiers, published, subset)
    arrival_days = {}
    histories = {}
    for inventory in subset:
        arrival_days[inventory] = sorted(map(published.__getitem__, truth[inventory]))
        for arm in ARMS:
            histories[(inventory, arm)] = QueueHistory()
    audit_days = 0
    with gzip.open(destination / 'daily_audit.jsonl.gz', 'rt') as handle:
        for line in handle:
            inventory, arm, day, tickets, queue, selected = json.loads(line)
            check_day(inventory, arm, day, tickets, queue, selected, histories[(inventory, arm)],
                      truth[inventory], arrival_days[inventory], published, rejected, pauses)
            audit_days += 1
    expected = {}
    with (destination / 'outcomes.csv').open(newline='') as handle:
        for row in csv.DictReader(handle):
            key = (row['inventory'], row['arm'])
            if key in histories and row['scenario'] == 'primary' and row['publication_year'] == 'all':
                expected[key] = row
    checks = []
    for (inventory, arm), history in histories.items():
        counts = coverage_counts(history, truth[inventory], verifiable, published, listings)
        require(history.last_day == LAST, 'Missing terminal audit day', inventory, arm, LAST)
        row = expected[(inventory, arm)]
        for measure, value in counts.items():
            require(value == int(row[measure]), f'{measure} differs', inventory, arm, LAST)
        addressable = counts['addressable']
        coverage = counts['preempted'] / addressable if addressable else None
        expected_coverage = float(row['coverage']) if row['coverage'] else None
        require(coverage == expected_coverage, 'Coverage differs', inventory, arm, LAST)
        checks.append({'inventory': inventory, 'arm': arm, **counts, 'coverage': coverage})
    return {'passed': True, 'audit_days': audit_days, 'coverage_cells': len(checks), 'checks': checks}, histories


def check_terminal(chain, destination, release, truth_path):
    """Recompute terminal snapshot coverage from the daily selection audit."""
    inventory_groups = json.loads((chain / 'inventories.json').read_text())
    inventories = {**inventory_groups['sampled'], **inventory_groups['named']}
    identifiers, published, listings, rejected, pauses = load_release(release)
    truth, verifiable = load_truth(truth_path, identifiers, published, inventories)
    histories = {}
    arrival_days = {}
    for inventory in inventories:
        histories[inventory] = QueueHistory()
        arrival_days[inventory] = sorted(map(published.__getitem__, truth[inventory]))
    audit_days = 0
    with gzip.open(destination / 'daily_selections.jsonl.gz', 'rt') as handle:
        for line in handle:
            inventory, arm, day, tickets, selected = json.loads(line)
            history = histories[inventory]
            require(arm == TERMINAL_ARM and day == history.last_day + 1 and day <= LAST,
                    'Unexpected arm or audit day', inventory, arm, day)
            arrivals = arrival_days[inventory]
            offered = 15 * bisect_left(arrivals, day) // 100 - 15 * bisect_left(arrivals, day - 1) // 100
            require(tickets == offered and len(selected) <= offered,
                    'Ticket ledger differs', inventory, arm, day)
            for column in selected:
                require(0 <= column < len(published) and column not in history.remediation
                        and active(column, day, published, rejected, pauses),
                        'Ineligible or duplicate selection', inventory, arm, day)
                history.remediation[column] = day
            history.spent += len(selected)
            history.last_day = day
            audit_days += 1
    expected = {}
    with (destination / 'outcomes.csv').open(newline='') as handle:
        for row in csv.DictReader(handle):
            if row['arm'] == TERMINAL_ARM:
                expected[row['inventory']] = row
    sampled = []
    named = {}
    for inventory, history in histories.items():
        require(history.last_day == LAST, 'Missing terminal audit day', inventory, TERMINAL_ARM, LAST)
        counts = coverage_counts(history, truth[inventory], verifiable, published, listings)
        row = expected[inventory]
        for measure in ('addressable', 'preempted', 'tickets_used', 'tickets_affected', 'tickets_false', 'tickets_unverifiable'):
            require(counts[measure] == int(row[measure]), f'{measure} differs', inventory, TERMINAL_ARM, LAST)
        addressable, preempted = counts['addressable'], counts['preempted']
        coverage = preempted / addressable if addressable else None
        require(coverage == (float(row['coverage']) if row['coverage'] else None),
                'Coverage differs', inventory, TERMINAL_ARM, LAST)
        if inventory in inventory_groups['named']:
            named[inventory] = {'addressable': addressable, 'preempted': preempted, 'coverage': coverage}
        elif coverage is not None:
            sampled.append(coverage)
    with (destination / 'sampled_outcomes.csv').open(newline='') as handle:
        expected_median = next(row['median'] for row in csv.DictReader(handle)
                               if row['arm'] == TERMINAL_ARM and row['metric'] == 'coverage')
    sampled_median = median(sampled)
    if sampled_median != float(expected_median):
        raise ValueError('Independent sampled-family coverage median differs')
    return {'passed': True, 'arm': TERMINAL_ARM, 'audit_days': audit_days, 'coverage_cells': len(histories),
            'sampled_inventories_with_addressable': len(sampled), 'sampled_median': sampled_median, 'named': named}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--terminal', action='store_true', help='check terminal snapshot selections')
    args = parser.parse_args()
    root = Path('results')
    chain = root / 'decision_chain'
    release, truth_path = root / 'epss' / 'release', root / 'stage2' / 'final_truth.jsonl'
    destination = chain
    if args.terminal:
        destination = chain / 'terminal_matcher'
        checks = check_terminal(chain, destination, release, truth_path)
    else:
        checks, _ = check(chain, release, truth_path)
    (destination / 'independent_check.json').write_text(json.dumps(checks, indent=2) + '\n')
    print(f"Exact agreement for {checks['coverage_cells']} cells and {checks['audit_days']} arm-days")


if __name__ == '__main__':
    main()
