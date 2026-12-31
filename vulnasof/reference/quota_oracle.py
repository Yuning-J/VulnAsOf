"""Feasible hindsight quota schedules and a certified optimistic bound."""
from collections import defaultdict
import math

import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp
from scipy.sparse import coo_array

from vulnasof.engine.kev_quota import QUOTAS


def score(schedule, deadlines):
    return np.count_nonzero((schedule > 0) & (schedule < deadlines))


def target_opportunities(actions):
    opportunities = defaultdict(list)
    for index, _, choices in actions:
        for column in set().union(*choices):
            opportunities[column].append(index)
    return opportunities


def hindsight_schedule(days, warmup, deadlines, preference, forced=None):
    """Build a feasible schedule, using labels only to select a legal daily cap."""
    repaired = warmup.copy()
    caps = np.empty(len(days), dtype=np.int16)
    forced = {} if forced is None else forced
    for index, queues in enumerate(days):
        if index in forced:
            cap = forced[index]
            action = queues.select(repaired, cap)
        else:
            def rank(choice):
                quota, selected = choice
                return np.count_nonzero(deadlines[selected] > queues.day), -abs(quota - preference), quota

            cap, action = max(queues.choices(repaired), key=rank)
        repaired[action] = queues.day
        caps[index] = cap
    return repaired, caps


def improve_schedule(days, deadlines, actions, fixed, schedule, caps):
    """Search calendar windows for a stronger witness under identical actions."""
    possible = target_opportunities(actions)

    def finish(trial, start, trial_caps):
        for index in range(start, len(days)):
            queues = days[index]
            trial[queues.select(trial, trial_caps[index])] = queues.day
        return score(trial, deadlines)

    def state_before(start):
        return np.where(schedule < days[start].day, schedule, 0)

    improved = True
    while improved:
        improved = False
        for column, opportunities in possible.items():
            if 0 < schedule[column] < deadlines[column]:
                continue
            before = score(schedule, deadlines)
            for index in opportunities:
                trial = state_before(index)
                for quota, action in days[index].choices(trial):
                    if column not in action:
                        continue
                    candidate = trial.copy()
                    candidate[action] = days[index].day
                    if finish(candidate, index + 1, caps) > before:
                        schedule = candidate
                        caps = caps.copy()
                        caps[index] = quota
                        break
                else:
                    continue
                improved = True
                break
            if 0 < schedule[column] < deadlines[column]:
                continue

            first, last = opportunities[0], opportunities[-1]
            alternate_caps = [quota for index, quota in enumerate(QUOTAS)
                              if 0 < fixed[index, column] < deadlines[column]]
            for lookback in (1, 3, 7, 14, 28, 60, 120, 240):
                start = max(0, first - lookback)
                for quota in alternate_caps + [q for q in QUOTAS if q not in alternate_caps]:
                    trial = state_before(start)
                    for index in range(start, last + 1):
                        queues = days[index]
                        trial[queues.select(trial, quota)] = queues.day
                        if 0 < trial[column] < deadlines[column]:
                            break
                    if 0 < trial[column] < deadlines[column] and finish(trial, index + 1, caps) > before:
                        schedule = trial
                        caps = caps.copy()
                        caps[start:index + 1] = quota
                        improved = True
                        break
                if 0 < schedule[column] < deadlines[column]:
                    break
    return schedule, caps


def guide_schedule(days, deadlines, actions, schedule, caps):
    """Try to clear higher-ranked tickets before a missed CVE's last useful days."""
    opportunities = target_opportunities(actions)

    for column, dates in opportunities.items():
        if 0 < schedule[column] < deadlines[column]:
            continue
        queue_options = []
        for index in dates:
            queues = days[index]
            state = np.where(schedule < queues.day, schedule, 0)
            for queue in (queues.first, queues.epss):
                ranks = np.flatnonzero(queue == column)
                if len(ranks):
                    blockers = queue[:ranks[0]]
                    queue_options.append((np.count_nonzero(state[blockers] == 0), index, blockers))

        improved = False
        for _, target_day, blockers in sorted(queue_options, key=lambda option: option[0])[:3]:
            blocker_mask = np.zeros_like(schedule, dtype=bool)
            blocker_mask[blockers] = True
            for lookback in (14, 60, 180, 420):
                start = max(0, target_day - lookback)
                for label_weight in (4, 16, 64):
                    trial = np.where(schedule < days[start].day, schedule, 0)
                    trial_caps = caps.copy()
                    for index in range(start, target_day + 1):
                        queues = days[index]
                        weights = (deadlines > queues.day)

                        def rank(choice):
                            quota, selected = choice
                            return (int(column in selected),
                                    label_weight * np.count_nonzero(weights[selected])
                                    + np.count_nonzero(blocker_mask[selected]),
                                    -abs(quota - caps[index]), quota)

                        quota, selected = max(queues.choices(trial), key=rank)
                        trial[selected] = queues.day
                        trial_caps[index] = quota
                        if 0 < trial[column] < deadlines[column]:
                            break
                    if not 0 < trial[column] < deadlines[column]:
                        continue
                    for tail_index in range(index + 1, len(days)):
                        tail = days[tail_index]
                        trial[tail.select(trial, caps[tail_index])] = tail.day
                    if score(trial, deadlines) > score(schedule, deadlines):
                        schedule, caps = trial, trial_caps
                        improved = True
                        break
                if improved:
                    break
            if improved:
                break
    return schedule, caps


def protect_schedule(days, earliest, deadlines, schedule, caps):
    """Explore long EPSS-heavy windows while protecting the current witness's hits."""
    missed = ((earliest > 0) & (earliest < deadlines) & ((schedule == 0) | (schedule >= deadlines)))
    for target in np.flatnonzero(missed):
        if 0 < schedule[target] < deadlines[target]:
            continue
        dates = [index for index, queues in enumerate(days)
                 if earliest[target] <= queues.day < deadlines[target] and target in queues.epss]
        if not dates:
            continue
        stop = dates[-1]
        previous_hits = (schedule > 0) & (schedule < deadlines)
        blocker_mask = np.zeros_like(schedule, dtype=bool)
        order = days[stop].epss
        blocker_mask[order[:np.flatnonzero(order == target)[0]]] = True
        improved = False
        for lookback in (10, 28, 60, 120, 240, 480, 900, len(days)):
            start = max(0, stop - lookback)
            for lead in (-60, -5, -2, 0, 3, 7, 60):
                for prefer_blockers in (False, True):
                    trial = np.where(schedule < days[start].day, schedule, 0)
                    trial_caps = caps.copy()
                    for index in range(start, stop + 1):
                        queues = days[index]

                        def rank(choice):
                            quota, selected = choice
                            protect = previous_hits[selected] & (schedule[selected] <= queues.day + lead)
                            protect &= deadlines[selected] > queues.day
                            clearing = np.count_nonzero(blocker_mask[selected]) if prefer_blockers else -quota
                            return int(target in selected), np.count_nonzero(protect), clearing, -quota

                        quota, selected = max(queues.choices(trial), key=rank)
                        trial[selected] = queues.day
                        trial_caps[index] = quota
                        if 0 < trial[target] < deadlines[target]:
                            break
                    if not 0 < trial[target] < deadlines[target]:
                        continue
                    for tail_index in range(index + 1, len(days)):
                        tail = days[tail_index]
                        trial[tail.select(trial, caps[tail_index])] = tail.day
                    if score(trial, deadlines) > score(schedule, deadlines):
                        schedule, caps = trial, trial_caps
                        improved = True
                        break
                if improved:
                    break
            if improved:
                break
    return schedule, caps


def optimistic_actions(days, earliest, deadlines):
    """Overapproximate which labelled CVEs each legal cap can select each day.

    Retain the CVE being tested, removing all other CVEs that could have been
    repaired earlier. A fixed cap cannot drop a surviving selection when other
    jobs are removed: KEV's remaining capacity only increases, and an increase
    of n seats can add at most n first-tier seats. The original EPSS selections
    therefore still fit. These eligibility sets relax simultaneous feasibility.
    """
    for index, queues in enumerate(days):
        optimistic_repairs = (earliest > 0) & (earliest < queues.day)
        candidate = np.union1d(queues.first, queues.epss)
        eligible = candidate[(deadlines[candidate] > queues.day) & (earliest[candidate] > 0)
                             & (earliest[candidate] <= queues.day)]
        if not len(eligible):
            continue
        hits = {quota: set() for quota in QUOTAS}
        for column in eligible:
            removed = optimistic_repairs[column]
            optimistic_repairs[column] = False
            for quota in QUOTAS:
                if column in queues.select(optimistic_repairs, quota):
                    hits[quota].add(int(column))
            optimistic_repairs[column] = removed
        actions = {}
        for quota, columns in hits.items():
            if columns:
                actions[frozenset(columns)] = quota
        if actions:
            yield index, queues.available(optimistic_repairs)[1], actions


def relaxed_oracle(actions, seconds=60):
    """Solve the cap-compatible assignment relaxation and certify an upper bound."""
    coefficients = []
    binary = []
    rows, columns, values, ceilings = [], [], [], []
    assignments = defaultdict(list)

    def variable(objective, integer):
        index = len(coefficients)
        coefficients.append(objective)
        binary.append(integer)
        return index

    def constrain(terms, ceiling):
        for column, coefficient in terms:
            rows.append(len(ceilings))
            columns.append(column)
            values.append(coefficient)
        ceilings.append(ceiling)

    action_vars = {}
    for day, room, choices in actions:
        by_cve = defaultdict(list)
        vars_for_day = []
        for targets, quota in choices.items():
            action = variable(0, 1)
            action_vars[action] = day, quota
            vars_for_day.append(action)
            for target in sorted(targets):
                by_cve[target].append(action)
        constrain(((index, 1) for index in vars_for_day), 1)
        slot_vars = []
        for target, permitting in by_cve.items():
            slot = variable(-1, 0)
            slot_vars.append(slot)
            assignments[target].append(slot)
            constrain([(slot, 1), *((index, -1) for index in permitting)], 0)
        constrain(((index, 1) for index in slot_vars), room)
    for slots in assignments.values():
        constrain(((slot, 1) for slot in slots), 1)
    if not coefficients:
        return 0, {}, 'No reachable labels'

    matrix = coo_array((values, (rows, columns)), shape=(len(ceilings), len(coefficients))).tocsc()
    solution = milp(coefficients, integrality=binary, bounds=Bounds(0, 1),
                    constraints=LinearConstraint(matrix, -np.inf, ceilings),
                    options={'time_limit': seconds, 'mip_rel_gap': 0.0})
    upper = len(assignments)
    if solution.mip_dual_bound is not None and math.isfinite(solution.mip_dual_bound):
        upper = min(upper, math.floor(-solution.mip_dual_bound + 1e-5))
    plan = {} if solution.x is None else {day: quota for index, (day, quota) in action_vars.items()
                                          if solution.x[index] > 0.5}
    return upper, plan, str(solution.message)
