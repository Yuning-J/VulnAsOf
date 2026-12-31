"""Replay slot allocation using only the verified release's dated views."""
import numpy as np

from vulnasof.engine.capacity import inflow_capacity
from vulnasof.policies.allocation import allocate, candidate_orders


def simulate_allocations(reader, quotas, last_day, fraction):
    first_day = reader.manifest['first_day']
    if not first_day <= last_day <= reader.manifest['last_day']:
        raise ValueError('Allocation replay ends outside the release')
    published = reader.catalog['published']
    capacities = inflow_capacity(published, first_day, last_day, fraction)
    remediation = np.zeros((len(quotas), len(published)), dtype=np.int32)
    first_slots = np.zeros((len(quotas), len(capacities)), dtype=np.int32)
    known_kev_slots = np.zeros_like(first_slots)
    reader.reset()
    for row, capacity in enumerate(capacities):
        if capacity == 0:
            continue
        day = first_day + row
        view = reader.view(day)
        if not len(view.columns):
            continue
        orders = candidate_orders(view)
        primary = view.published >= first_day
        for i, quota in enumerate(quotas):
            backlog = np.flatnonzero(primary & (remediation[i, view.columns] == 0))
            if len(backlog):
                chosen, first_slots[i, row] = allocate(orders, backlog, view.kev, int(capacity), quota)
                remediation[i, view.columns[chosen]] = day
                known_kev_slots[i, row] = np.count_nonzero(view.kev[chosen])
        if row % 250 == 0:
            print(f'Allocation replay day {row + 1}/{len(capacities)}', flush=True)
    return remediation, first_slots, known_kev_slots, capacities
