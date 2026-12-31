"""Separate earlier and additional admissions in the archived Qwen3.8 replay."""
from collections import Counter, defaultdict
import csv
from datetime import date
import gzip
import json

import numpy as np

from experiments import decision_chain_llm as chain
from experiments.decision_chain_inputs import FIRST, INVENTORY_COUNT, LAST, cohort_columns, verify_file
from experiments.decision_chain_llm_pooled import QWEN38, checked_counts
from experiments.decision_chain_replay import build_runs
from experiments.epss_cohort import replay_dated
from experiments.revision_admission_flow import ARCHIVE, DESTINATION, POOLED, model_admissions, pair_records
from experiments.revision_admission_totals import count_admissions
from experiments.revision_batch3_inputs import RANKINGS, fingerprints, replay_inputs
from vulnasof.signals.files import write_csv

PAIR_DATES = DESTINATION / 'pair_dates.csv.gz'
ALLOWANCES = RANKINGS / 'allowances.csv'
MATCHERS = {'either': 'rules', 'earlier': 'earlier only', 'additional': 'additional only', 'either+llm': 'union'}
REFERENCE_CLASSES = ('within_reference', 'other_product', 'no_verifiable_product')
EXPECTED_COVERAGE = {'Two-tier': (703, 690), 'CVSS-any': (1221, 1275)}


def split_entries(rules, model):
    """Separate changes in timing from changes in membership using the entire rule history."""
    union = chain.union_entries(rules, model)
    earlier = rules.copy()
    additional = rules.copy()
    changes = {}
    for column, day in model.items():
        if column not in rules:
            additional[column] = day
            changes[column] = 'new'
        elif day < rules[column]:
            earlier[column] = day
            changes[column] = 'moved forward'
    return earlier, additional, union, changes


def partition(reader, rules, model, truth, verifiable):
    cohort = set(cohort_columns(reader).values())
    totals = count_admissions(rules, model, cohort)
    counts = {'moved forward': Counter(), 'new': Counter()}
    groups = {'either': rules, 'earlier': {}, 'additional': {}, 'either+llm': {}}
    timely = {}
    for inventory, entries in rules.items():
        if not entries.keys() <= cohort or not model[inventory].keys() <= cohort:
            raise ValueError(f'Admission outside the publication cohort in {inventory}')
        earlier, additional, union, changes = split_entries(entries, model[inventory])
        groups['earlier'][inventory] = earlier
        groups['additional'][inventory] = additional
        groups['either+llm'][inventory] = union
        for column, category in changes.items():
            tally = counts[category]
            tally['pairs'] += 1
            if column in truth[inventory]:
                tally['within_reference'] += 1
                listing = int(reader.listings[column])
                if union[column] < listing <= LAST and not 0 < entries.get(column, 0) < listing:
                    timely[inventory, str(reader.catalog['identifiers'][column])] = category
                    tally['added_timely'] += 1
            elif column in verifiable:
                tally['other_product'] += 1
            else:
                tally['no_verifiable_product'] += 1
    if counts['new']['pairs'] != totals['model_only']:
        raise ValueError('New admissions differ from the cohort union minus rules')
    return groups, totals, counts, timely


def check_dates(records, timely):
    """Match every B3 pair, including both policies' ticket dates and the added timely set."""
    remaining = set(records)
    archived_timely = {}
    with gzip.open(PAIR_DATES, 'rt', newline='') as handle:
        for row in csv.DictReader(handle):
            key = row.pop('inventory'), row.pop('cve')
            if key not in remaining or any(records[key][field] != int(value) for field, value in row.items()):
                raise ValueError(f'Archived admission or ticket dates differ for {key}')
            remaining.remove(key)
            listing = int(row['listing'])
            rules = int(row['either'])
            if 0 < int(row['either+llm']) < listing and not 0 < rules < listing:
                archived_timely[key] = 'moved forward' if rules else 'new'
    if remaining or len(records) != 6261 or archived_timely != timely:
        raise ValueError('Addressable pairs or added timely admissions differ from B3')


def archived_budgets(inventories):
    budgets = {}
    with ALLOWANCES.open(newline='') as handle:
        for row in csv.DictReader(handle):
            name = row['inventory']
            if name in budgets:
                raise ValueError(f'Duplicate allowance for {name}')
            budgets[name] = int(row['primary_tickets'])
    if len(budgets) != INVENTORY_COUNT or budgets.keys() != set(inventories) or sum(budgets.values()) != 175096:
        raise ValueError('Archived primary allowances differ')
    return budgets


def ticket_usage(runs, budgets):
    """Retain day-specific rule usage to look up each union gain in its own inventory."""
    costs = defaultdict(Counter)
    rule_days = {}
    for run in runs:
        chosen = run.remediation > 0
        used = np.bincount(run.remediation[chosen] - FIRST, minlength=len(run.tickets))
        if int(run.tickets.sum()) != budgets[run.inventory] or np.any(used > run.tickets):
            raise ValueError(f'Incorrect ticket allowance or use for {run.inventory}, {run.arm.name}')
        costs[run.arm.name].update(tickets_used=int(used.sum()), outside=int((chosen & ~run.is_affected).sum()))
        if run.arm.matcher == 'either':
            rule_days[run.arm.policy, run.inventory] = run.tickets, used
    return costs, rule_days


def covered_pairs(records, arm, delay=0):
    """A ticket must exist and complete strictly before listing."""
    covered = set()
    for pair, dates in records.items():
        selected = dates[arm]
        if selected > 0 and dates['listing'] - selected > delay:
            covered.add(pair)
    return covered


def gain_rows(records, policy, gained, rule_days):
    rows = []
    for inventory, cve in sorted(gained):
        dates = records[inventory, cve]
        selected = dates[f'either+llm/{policy}/dated']
        offered, used = rule_days[policy, inventory]
        offset = selected - FIRST
        unused = int(offered[offset] - used[offset])
        rows.append((policy, inventory, cve, date.fromordinal(selected), offered[offset], used[offset],
                     unused, int(unused > 0), int(dates['either'] >= dates['listing'])))
    return rows


def replay_rows(records, costs, rule_days, archived):
    rows = []
    gains = []
    for policy in chain.POLICIES:
        baseline = covered_pairs(records, f'either/{policy}/dated')
        for matcher, label in MATCHERS.items():
            arm = f'{matcher}/{policy}/dated'
            covered = covered_pairs(records, arm)
            gained = covered - baseline
            lost = baseline - covered
            used, outside = costs[arm]['tickets_used'], costs[arm]['outside']
            if matcher in ('either', 'either+llm'):
                index = int(matcher == 'either+llm')
                reference = archived[arm]
                if (len(covered) != EXPECTED_COVERAGE[policy][index] or used != (174152, 174323)[index]
                        or (used, outside, len(covered)) != (reference['tickets_used'], reference['outside_truth'],
                                                            reference['preempted'])):
                    raise ValueError(f'Archived ticket or coverage totals differ for {arm}')
            rows.append((policy, label, used, outside, len(covered), len(gained), len(lost), len(gained) - len(lost)))
            if matcher == 'either+llm':
                gains.extend(gain_rows(records, policy, gained, rule_days))
    return rows, gains


def run_admissions(destination, pins):
    pins.update(fingerprints(POOLED, PAIR_DATES))
    pooled = json.loads(POOLED.read_text())
    controls = chain.make_arms('pooled', ('either', 'either+llm'), (15,))
    paths = [ARCHIVE / 'inputs.json', ARCHIVE / 'inventories.json']
    for arm in controls:
        name = f"primary__{arm.matcher}__{arm.policy.replace('-', '_')}__capacity_15.csv"
        paths.append(ARCHIVE / 'outcomes' / name)
    for path in paths:
        pins[str(path)] = verify_file(path, pooled['input_digests'][str(path)])
    reader, inventories, truth, verifiable, rules = replay_inputs()
    budgets = archived_budgets(inventories)
    model = model_admissions(reader, inventories, pooled, pins)
    groups, totals, counts, timely = partition(reader, rules, model, truth, verifiable)
    arms = chain.make_arms('pooled', MATCHERS, (15,))
    runs = build_runs(inventories, truth, verifiable, None, groups, reader, FIRST, LAST, arms)
    chain.assert_truth_budget_schedules(runs)
    replay_dated(reader, runs)
    control_runs = []
    for run in runs:
        if run.arm in controls:
            control_runs.append(run)
    archived = checked_counts(QWEN38, 15, control_runs, reader)
    records = pair_records(runs, reader)
    check_dates(records, timely)
    costs, rule_days = ticket_usage(runs, budgets)
    rows, gains = replay_rows(records, costs, rule_days, archived)
    breakdown = []
    for category, tally in counts.items():
        breakdown.append((category, tally['pairs'], *map(tally.__getitem__, REFERENCE_CLASSES), tally['added_timely']))
    write_csv(destination / 'admissions.csv', ('change', 'pairs', *REFERENCE_CLASSES, 'added_timely'), breakdown)
    write_csv(destination / 'replays.csv', ('ranking', 'arm', 'tickets_used', 'outside_reference', 'covered',
                                           'gained', 'lost', 'net'), rows)
    gain_fields = ('ranking', 'inventory', 'cve', 'union_ticket_date', 'rules_offered', 'rules_used',
                   'rules_unused', 'any_unused', 'rules_on_or_after_listing')
    write_csv(destination / 'gains.csv', gain_fields, gains)
    return {'model': QWEN38, 'admissions': totals, 'offered': sum(budgets.values()), 'inventories': len(budgets),
            'checked_inventory_arms': len(control_runs), 'checked_pair_dates': len(records),
            'checked_added_timely': len(timely)}, records
