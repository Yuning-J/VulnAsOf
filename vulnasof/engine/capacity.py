"""Capacity schedules with previous-day arrivals and no capacity carryover."""
import numpy as np


def inflow_capacity(publication_days, first_day, last_day, fraction):
    """Count all admitted publications as arrivals, including later rejected CVEs."""
    if not 0 <= fraction <= 1:
        raise ValueError('Capacity fraction must be in [0, 1]')
    days = last_day - first_day + 1
    primary = publication_days[(publication_days >= first_day) & (publication_days <= last_day)]
    arrivals = np.bincount(primary - first_day, minlength=days)
    cumulative_arrivals = np.concatenate(([0], np.cumsum(arrivals)))
    capacities = np.zeros(days, dtype=np.int32)
    for row in range(days):
        count = cumulative_arrivals[row] - cumulative_arrivals[max(0, row - 28)]
        capacities[row] = round(fraction * int(count) / 28)
    return capacities


def fixed_capacity(universe_size, days, fraction):
    if not 0 <= fraction <= 1 or days <= 0:
        raise ValueError('Invalid fixed capacity parameters')
    return np.full(days, int(np.floor(fraction * universe_size / days)), dtype=np.int32)
