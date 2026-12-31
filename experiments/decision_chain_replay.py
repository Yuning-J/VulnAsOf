"""Inventory queues, cumulative ticket allowances and fixed-priority replay."""
from dataclasses import dataclass, replace

import numpy as np

from experiments.decision_chain_matching import snapshot_alerts
from vulnasof.policies.ranking import decision_priorities, top_columns
from vulnasof.signals.decision_view import DecisionView

TWO_TIER_NO_AGE = 'Two-tier-no-age'


@dataclass(frozen=True)
class Arm:
    scenario: str
    matcher: str
    policy: str
    clock: str
    capacity_pct: int
    listed_policy: str | None = None
    carry_over: bool = False

    @property
    def name(self):
        return f'{self.matcher}/{self.policy}/{self.clock}'


@dataclass
class InventoryRun:
    inventory: str
    arm: Arm
    columns: np.ndarray
    entries: np.ndarray
    is_affected: np.ndarray
    is_verifiable: np.ndarray
    tickets: np.ndarray
    remediation: np.ndarray
    audit: bool


def fixed_arms():
    """Return the core factorial and each one-factor sensitivity design."""
    arms = []
    for scenario, capacity in (('primary', 15), ('capacity_30', 30), ('trusted', 15)):
        for matcher in ('either', 'snapshot'):
            for clock in ('dated', 'snapshot'):
                arms.append(Arm(scenario, matcher, 'Two-tier', clock, capacity))
    for matcher in ('nvd-cpe', 'either+recovery'):
        for clock in ('dated', 'snapshot'):
            arms.append(Arm('matcher', matcher, 'Two-tier', clock, 15))
    for policy in ('CVSS-any', 'EPSS'):
        for matcher in ('either', 'snapshot'):
            for clock in ('dated', 'snapshot'):
                arms.append(Arm('ranking', matcher, policy, clock, 15))
    return arms


def ticket_allowances(affected_publications, first_day, last_day, capacity_pct):
    """Offer each increment of the prior-day cumulative floor exactly once."""
    arrivals = np.bincount(affected_publications - first_day, minlength=last_day - first_day + 1)
    cumulative = np.cumsum(arrivals, dtype=np.int64) * capacity_pct // 100
    prior_day_allowance = np.concatenate(([0], cumulative[:-1]))
    return np.diff(prior_day_allowance, prepend=0)


def build_run(inventory, arm, entries, true_columns, verifiable, published, first_day, last_day, audit=False,
              *, tickets=None):
    """Keep only CVEs that can enter this queue or affect its truth-based budget."""
    columns = np.array(sorted(entries.keys() | true_columns.keys()), dtype=np.int32)
    admitted = []
    is_affected = []
    is_verifiable = []
    for column in columns:
        admitted.append(entries.get(column, 0))
        is_affected.append(column in true_columns)
        is_verifiable.append(column in verifiable)
    is_affected = np.asarray(is_affected, dtype=bool)
    if tickets is None:
        tickets = ticket_allowances(published[columns[is_affected]], first_day, last_day, arm.capacity_pct)
    return InventoryRun(inventory, arm, columns, np.asarray(admitted, dtype=np.int32),
                        is_affected, np.asarray(is_verifiable, dtype=bool), tickets,
                        np.zeros(len(columns), dtype=np.int32), audit)


def eligible_snapshot_entries(reader, matched_columns):
    """Apply the publication and rejection gate to a fixed set of matches."""
    entries = snapshot_alerts(matched_columns, reader.catalog['published'])
    for column, retired, resumed in reader.rejection_pauses:
        if column in entries and retired <= entries[column] < resumed:
            entries[column] = resumed
    admitted = {}
    for column, day in entries.items():
        if reader.rejections[column] == 0 or day < reader.rejections[column]:
            admitted[column] = day
    return admitted


def build_runs(inventories, truth, verifiable, trusted, alerts, reader, first_day, last_day, arms=None,
               *, ticket_schedules=None):
    """Give every arm a separate remediation history on its fixed cohort."""
    runs = []
    if arms is None:
        arms = fixed_arms()
    publications = reader.catalog['published']
    audited = set(list(inventories)[:5])
    for inventory in inventories:
        if not inventory.startswith('sampled_'):
            audited.add(inventory)
        affected = truth[inventory]
        tickets = ticket_schedules[inventory] if ticket_schedules is not None else None
        inventory_alerts = {'snapshot': eligible_snapshot_entries(reader, affected)}
        for matcher, matcher_alerts in alerts.items():
            inventory_alerts[matcher] = matcher_alerts[inventory]
        for arm in arms:
            entries = inventory_alerts[arm.matcher]
            true_columns = affected
            if arm.scenario == 'trusted':
                entries = select_trusted(entries, trusted)
                true_columns = select_trusted(affected, trusted)
            runs.append(build_run(inventory, arm, entries, true_columns, verifiable, publications,
                                  first_day, last_day, inventory in audited and arm.scenario == 'primary',
                                  tickets=tickets))
    return runs


def select_trusted(columns, trusted):
    only_trusted = {}
    for column, value in columns.items():
        if trusted[column]:
            only_trusted[column] = value
    return only_trusted


def select_for_day(run, day, capacity, positions, kev, priorities, *, listed_priorities=None):
    """Return local queue and selected positions, then apply same-day remediation."""
    positions_in_view = positions[run.columns]
    is_eligible = (run.entries > 0) & (run.entries <= day) & (run.remediation == 0) & (positions_in_view >= 0)
    queue = np.flatnonzero(is_eligible)
    if not capacity or not len(queue):
        return queue, queue[:0]
    if capacity >= len(queue) and listed_priorities is None:
        selected = queue
    else:
        queued_positions = positions_in_view[queue]
        is_listed = kev[queued_positions]
        listed_priority = priorities['Two-tier'] if listed_priorities is None else listed_priorities
        listed_scores = listed_priority[queued_positions]
        known = top_columns(listed_scores, np.flatnonzero(is_listed), capacity)
        if listed_priorities is not None and len(known) > 1:
            known = known[np.argsort(listed_scores[known])[::-1]]
        remaining = top_columns(priorities[run.arm.policy][queued_positions], np.flatnonzero(~is_listed),
                                capacity - len(known))
        selected = queue[np.concatenate((known, remaining))]
    run.remediation[selected] = day
    return queue, selected


def restrict_view(view, relevant):
    """Drop irrelevant columns without changing the relative policy order."""
    included = relevant[view.columns]
    return DecisionView(view.day, view.columns[included], view.identifiers[included], view.published[included],
                        view.lexical[included], view.cvss[included], view.epss[included], view.lev[included],
                        view.ssvc[included], view.kev[included], view.model_version)


def replay(reader, runs, first_day, last_day, age_days, severity, audit_writer=None):
    """Step every inventory through day close with one shared ranking per clock."""
    reader.reset()
    relevant = np.zeros(len(reader.listings), dtype=bool)
    no_age_clocks = set()
    for run in runs:
        relevant[run.columns[run.entries > 0]] = True
        if run.arm.policy == TWO_TIER_NO_AGE:
            no_age_clocks.add(run.arm.clock)
    balances = [0] * len(runs)
    positions = np.full(len(relevant), -1, dtype=np.int32)
    last_epss = reader.epss[last_day - reader.manifest['first_day']]
    snapshot_cvss = reader.catalog['snapshot']
    for offset, day in enumerate(range(first_day, last_day + 1)):
        view = restrict_view(reader.view(day), relevant)
        positions.fill(-1)
        positions[view.columns] = np.arange(len(view.columns))
        priorities = {}
        if len(view.columns):
            priorities['dated'] = decision_priorities(view, age_days, severity)
            snapshot = replace(view, cvss=snapshot_cvss[view.columns], epss=last_epss[view.columns])
            priorities['snapshot'] = decision_priorities(snapshot, age_days, severity)
            if no_age_clocks:
                oldest_age = day - int(view.published.min())
                views = {'dated': view, 'snapshot': snapshot}
                for clock in no_age_clocks:
                    priorities[clock][TWO_TIER_NO_AGE] = decision_priorities(views[clock], oldest_age, severity)['Two-tier']
        for index, run in enumerate(runs):
            tickets = int(run.tickets[offset]) + balances[index]
            if not tickets and not run.audit:
                continue
            listed_priorities = None
            if run.arm.listed_policy is not None and priorities:
                listed_priorities = priorities['dated'][run.arm.listed_policy]
            queue, selected = select_for_day(run, day, tickets, positions, view.kev, priorities.get(run.arm.clock),
                                             listed_priorities=listed_priorities)
            if run.arm.carry_over:
                balances[index] = tickets - len(selected)
            if run.audit and audit_writer is not None:
                audit_writer(run, day, tickets, run.columns[queue], run.columns[selected])
        if offset % 100 == 0:
            print(f'Replay day {offset + 1}/{last_day - first_day + 1}', flush=True)
