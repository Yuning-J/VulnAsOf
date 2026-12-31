"""Daily capacity-constrained replay; policies receive only DecisionView."""
import numpy as np

from vulnasof.engine.capacity import fixed_capacity, inflow_capacity
from vulnasof.policies.ranking import decision_priorities, random_columns, top_columns
from vulnasof.reference.ranking import oracle_priorities, snapshot_priorities


def simulate(reader, runs, labels, age_days, severity, kev_first=False,
             *, extra_priorities=None, decision_observer=None):
    """Replay policies, optionally supplying dated priorities and a decision audit.

    Extra priorities receive only the current view. The observer receives the
    eligible backlog before the common prefix and all selected local positions.
    """
    first_day = reader.manifest['first_day']
    last_day = reader.manifest['last_day']
    publication_days = reader.catalog['published']
    oracle_label_sets = []
    for run in runs:
        if run.policy == 'Oracle' and run.label_set not in oracle_label_sets:
            oracle_label_sets.append(run.label_set)
    capacities = {}
    for run in runs:
        key = run.mode, run.fraction, run.population
        if key not in capacities:
            universe_size = len(publication_days) if run.population == 'legacy' else np.count_nonzero(publication_days >= first_day)
            if run.mode == 'fixed':
                capacities[key] = fixed_capacity(universe_size, last_day - first_day + 1, run.fraction)
            elif run.mode == 'inflow':
                capacities[key] = inflow_capacity(publication_days, first_day, last_day, run.fraction)
            else:
                raise ValueError(f'Unknown capacity mode: {run.mode}')
    reader.reset()
    for row, day in enumerate(range(first_day, last_day + 1)):
        # The dated view removes rejected CVEs before ranking; rejection is not remediation.
        view = reader.view(day)
        if len(view.columns) == 0:
            for run in runs:
                run.offered_capacity += int(capacities[(run.mode, run.fraction, run.population)][row])
            continue
        priorities = decision_priorities(view, age_days, severity)
        if extra_priorities is not None:
            priorities.update(extra_priorities(view))
        priorities.update(snapshot_priorities(view, reader.catalog['snapshot']))
        oracle_rankings = {}
        for label_set in oracle_label_sets:
            oracle_rankings[label_set] = oracle_priorities(view, labels[label_set])
        primary = view.published >= first_day
        for run in runs:
            capacity = int(capacities[(run.mode, run.fraction, run.population)][row])
            run.offered_capacity += capacity
            if capacity == 0:
                continue
            eligible = np.ones(len(view.columns), dtype=bool) if run.population == 'legacy' else primary
            backlog = np.flatnonzero(eligible & (run.remediation_days[view.columns] == 0))
            if len(backlog) == 0:
                continue
            eligible_backlog = backlog
            known = backlog[:0]
            if kev_first:
                known = top_columns(priorities['Two-tier'], backlog[view.kev[backlog]], capacity)
                backlog = backlog[~view.kev[backlog]]
                capacity -= len(known)
            if run.policy == 'Random':
                chosen = random_columns(backlog, capacity, run.generator)
            elif run.policy == 'Oracle':
                chosen = top_columns(oracle_rankings[run.label_set], backlog, capacity)
            else:
                chosen = top_columns(priorities[run.policy], backlog, capacity)
            selected = np.concatenate((known, chosen))
            run.remediation_days[view.columns[selected]] = day
            if decision_observer is not None:
                decision_observer(run, view, eligible_backlog, selected)
        if row % 100 == 0:
            print(f'Replay day {row + 1}/{last_day - first_day + 1}', flush=True)
    return capacities
