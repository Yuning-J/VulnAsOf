"""Describe ticket supply, eligible queues and early inventory fixes."""
from collections import defaultdict
import csv
import gzip
import json

import numpy as np

from experiments.decision_chain_inputs import (
    FIRST, INVENTORY_COUNT, LAST, cohort_columns, inventory_index, load_matching_inputs, project_truth, verify_file,
)
from experiments.decision_chain_matching import first_inventory_alerts
from experiments.decision_chain_replay import Arm, build_runs, replay
from vulnasof.evaluation.outcomes import per_cve_outcomes
from vulnasof.signals.files import sha256_file


def distribution(values):
    """Summarize observations with linear percentiles and an exact zero count."""
    fields = ('min', 'p10', 'p25', 'median', 'p75', 'p90', 'max')
    quantiles = np.quantile(values, (0, 0.1, 0.25, 0.5, 0.75, 0.9, 1))
    return {'observations': len(values), 'zero': int(np.count_nonzero(np.asarray(values) == 0)),
            'mean': float(np.mean(values)), **dict(zip(fields, map(float, quantiles), strict=True))}


def continuous_queue(published, rejections, pauses, remediation, first, last):
    """Count primary-universe CVEs eligible before each day's remediation."""
    stop = np.where(remediation > 0, remediation + 1, last + 1)
    stop = np.minimum(stop, np.where(rejections > 0, rejections, last + 1))
    included = (published >= first) & (published < stop)
    days = last - first + 1
    changes = np.bincount(published[included] - first, minlength=days + 1)
    changes -= np.bincount(stop[included] - first, minlength=days + 1)
    for column, retired, resumed in pauses:
        if included[column]:
            start_pause = max(published[column], retired)
            stop_pause = min(stop[column], resumed)
            if start_pause < stop_pause:
                changes[start_pause - first] -= 1
                changes[stop_pause - first] += 1
    return np.cumsum(changes[:-1])


def continuous_diagnostics(reader, schedules, capacities):
    first = reader.manifest['first_day']
    rows = {}
    for window, start in (('full_replay', first), ('inventory_replay_days', FIRST)):
        offset = start - first
        rows[window] = []
        for capacity, tickets in capacities.items():
            selected = tickets[offset:]
            queues = {}
            for policy, remediation in schedules[capacity].items():
                queue = continuous_queue(reader.catalog['published'], reader.rejections, reader.rejection_pauses,
                                         remediation, first, LAST)
                queues[policy] = distribution(queue[offset:][selected > 0])
            rows[window].append({'capacity': capacity, 'daily_tickets': distribution(selected),
                                 'queue_at_decision': queues})
    return rows


class InventoryQueues:
    """Collect eligible queue sizes when the inventory has tickets to spend."""

    def __init__(self):
        self.sizes = defaultdict(list)

    def observe(self, run, day, tickets, queue, selected):
        if tickets > 0:
            self.sizes[run.arm.policy].append(len(queue))


def saved_inventory_measurements(path, arms):
    """Load saved ticket totals and addressable-pair coverage flags."""
    flags = defaultdict(dict)
    with gzip.open(path / 'primary_indicators.csv.gz', 'rt', newline='') as handle:
        for row in csv.DictReader(handle):
            if row['arm'] in arms:
                flags[row['inventory'], row['arm']][row['cve']] = int(row['covered'])
    with (path / 'allowances.csv').open(newline='') as handle:
        tickets = {}
        for row in csv.DictReader(handle):
            tickets[row['inventory']] = int(row['primary_tickets'])
    return flags, tickets


def inventory_pair_diagnostic(reader, runs, flags, tickets):
    """Check both reconstructed arms against saved flags and count CVSS-only fixes."""
    policies = defaultdict(dict)
    for run in runs:
        policies[run.inventory][run.arm.policy] = run
    counts = {'addressable_pairs': 0, 'cvss_only': 0, 'cvss_only_within_three_days': 0, 'two_tier_only': 0}
    daily_tickets = []
    for inventory, arms in policies.items():
        cvss, two_tier = arms['CVSS-any'], arms['Two-tier']
        if not np.array_equal(cvss.columns, two_tier.columns) or not np.array_equal(cvss.tickets, two_tier.tickets):
            raise ValueError(f'Inventory arms do not share the same columns and tickets: {inventory}')
        if int(cvss.tickets.sum()) != tickets[inventory]:
            raise ValueError(f'Daily tickets do not sum to the saved total: {inventory}')
        daily_tickets.extend(cvss.tickets)
        published = reader.catalog['published'][cvss.columns]
        listings = reader.listings[cvss.columns]
        covered = {}
        for run in (cvss, two_tier):
            outcomes = per_cve_outcomes(run.remediation, listings, published, LAST)
            addressable = outcomes.addressable & run.is_affected
            expected = flags[inventory, run.arm.name]
            verified = {}
            for index in np.flatnonzero(addressable):
                identifier = str(reader.catalog['identifiers'][run.columns[index]])
                verified[identifier] = int(outcomes.preempted[index])
            if verified != expected:
                raise ValueError(f'Reconstructed coverage disagrees with saved indicators: {inventory}/{run.arm.name}')
            covered[run.arm.policy] = addressable & outcomes.preempted
        cvss_only = covered['CVSS-any'] & ~covered['Two-tier']
        lag = cvss.remediation - published
        counts['addressable_pairs'] += len(expected)
        counts['cvss_only'] += int(np.count_nonzero(cvss_only))
        counts['cvss_only_within_three_days'] += int(np.count_nonzero(cvss_only & (lag >= 0) & (lag <= 3)))
        counts['two_tier_only'] += int(np.count_nonzero(covered['Two-tier'] & ~covered['CVSS-any']))
    return counts, distribution(daily_tickets)


def inventory_diagnostics(reader, results, pins):
    """Reconstruct only the two dated inventory arms missing complete saved queues and fix dates."""
    chain = results / 'decision_chain'
    stage2 = results / 'stage2'
    executable = results / 'decision_chain_executable_rankings'
    records, dictionary, _, stage2_pins = load_matching_inputs(reader, stage2)
    archived = json.loads((chain / 'inputs.json').read_text())
    if archived['stage2'] != stage2_pins or archived['release_manifest_sha256'] != reader.digest:
        raise ValueError('Inventory inputs differ from the decision-chain release or matching cache')
    archive_pins = json.loads((chain / 'terminal_matcher' / 'inputs.json').read_text())['baseline_files']
    inventory_path = chain / 'inventories.json'
    pins[str(inventory_path)] = verify_file(inventory_path, archive_pins['inventories.json'])
    for name, digest in stage2_pins.items():
        pins[str(stage2 / name)] = digest
    for path in (chain / 'inputs.json', chain / 'terminal_matcher' / 'inputs.json', stage2 / 'cache_checksums.json',
                 stage2 / 'input_provenance.json', stage2 / 'truth_provenance.json', stage2 / 'artifacts.json',
                 executable / 'primary_indicators.csv.gz', executable / 'allowances.csv'):
        pins[str(path)] = sha256_file(path)

    inventories = json.loads(inventory_path.read_text())['sampled']
    arms = (Arm('executable_rankings', 'either', 'CVSS-any', 'dated', 15, 'Two-tier'),
            Arm('executable_rankings', 'either', 'Two-tier', 'dated', 15, 'Two-tier'))
    flags, tickets = saved_inventory_measurements(executable, tuple(arm.name for arm in arms))
    if len(inventories) != INVENTORY_COUNT or set(inventories) != set(tickets):
        raise ValueError('Saved inventory sample and allowances disagree')
    cohort = cohort_columns(reader)
    owners = inventory_index(inventories)
    truth, verifiable = project_truth(stage2 / 'final_truth.jsonl', cohort, owners)
    print('Reconstructing dated admissions for the two inventory arms', flush=True)
    alerts = first_inventory_alerts(records, cohort, dictionary, None, owners, LAST)
    runs = build_runs(inventories, truth, verifiable, None, alerts, reader, FIRST, LAST, arms)
    for run in runs:
        run.audit = True
    queues = InventoryQueues()
    replay(reader, runs, FIRST, LAST, 3, 9.0, audit_writer=queues.observe)
    pairs, daily_tickets = inventory_pair_diagnostic(reader, runs, flags, tickets)
    distributions = {}
    for policy, values in queues.sizes.items():
        distributions[policy] = distribution(values)
    return {'inventories': len(inventories), 'capacity': 0.15, 'daily_tickets': daily_tickets,
            'queue_at_decision': distributions, 'coverage_pairs': pairs}
