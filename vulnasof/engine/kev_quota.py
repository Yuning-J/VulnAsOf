"""KEV-first quota replay and safe candidate pruning for hindsight search."""
from dataclasses import dataclass

import numpy as np

from vulnasof.engine.capacity import inflow_capacity
from vulnasof.policies.allocation import candidate_orders, combine
from vulnasof.policies.ranking import top_columns


QUOTAS = tuple(range(0, 101, 10))


@dataclass(frozen=True)
class QuotaDay:
    day: int
    capacity: int
    kev: np.ndarray
    first: np.ndarray
    epss: np.ndarray

    def available(self, repaired):
        known = self.kev[repaired[self.kev] == 0][:self.capacity]
        remaining = self.capacity - len(known)
        first = self.first[repaired[self.first] == 0][:remaining]
        epss = self.epss[repaired[self.epss] == 0][:remaining]
        return known, remaining, first, epss

    def select(self, repaired, quota):
        known, remaining, first, epss = self.available(repaired)
        keep = remaining * quota // 100
        return np.concatenate((known, combine(first[:keep], epss, remaining)))

    def choices(self, repaired):
        """Yield each distinct action once, favoring the larger cap on exact ties."""
        known, remaining, first, epss = self.available(repaired)
        seen = set()
        for quota in reversed(QUOTAS):
            keep = min(len(first), remaining * quota // 100)
            if keep in seen:
                continue
            seen.add(keep)
            yield quota, np.concatenate((known, combine(first[:keep], epss, remaining)))


def shortlist(priority, candidates, certain_open, capacity):
    certain = candidates[certain_open[candidates]]
    if len(certain) >= capacity:
        prefix = top_columns(priority, certain, capacity)
        candidates = candidates[priority[candidates] >= np.min(priority[prefix])]
    return candidates[np.argsort(-priority[candidates])]


def prepare_quota_days(reader, first_evaluation_day, fraction):
    """Compute candidate supersets and the earliest optimistic repair day.

    In each ranking, a CVE behind K certainly open CVEs cannot be selected:
    the first-tier prefix can delete at most as many EPSS competitors as seats
    it uses. The earliest-possible and guaranteed sets overapproximate and
    underapproximate repairs from all feasible histories, respectively.
    """
    first_day = reader.manifest['first_day']
    last_day = reader.manifest['last_day']
    published = reader.catalog['published']
    capacities = inflow_capacity(published, first_day, last_day, fraction)
    possible = np.zeros(len(published), dtype=np.int32)
    certain = np.zeros(len(published), dtype=bool)
    days = []
    reader.reset()
    for offset, capacity in enumerate(capacities):
        day = first_day + offset
        if not capacity:
            continue
        view = reader.view(day)
        active = (view.published >= first_day) & ~certain[view.columns]
        if not np.any(active):
            continue
        critical, cvss, epss = candidate_orders(view)
        two_tier = np.where(critical, cvss + int(np.max(epss)) + 1, epss)
        open_certain = possible[view.columns] == 0
        kev = shortlist(two_tier, np.flatnonzero(active & view.kev), open_certain, capacity)
        unlisted = active & ~view.kev
        fresh = shortlist(cvss, np.flatnonzero(unlisted & critical), open_certain, capacity)
        regular = shortlist(epss, np.flatnonzero(unlisted), open_certain, capacity)
        queues = QuotaDay(day, int(capacity), view.columns[kev], view.columns[fresh], view.columns[regular])
        if day < first_evaluation_day:
            warmup_action = queues.select(possible, 100)
            possible[warmup_action] = day
            certain[warmup_action] = True
        else:
            days.append(queues)
            # Deleting additional open tickets cannot remove a surviving ticket
            # from a fixed-cap action. Across caps the 0% and 100% actions cover
            # all possible selections: any EPSS selection ranks within K before
            # removing the first-tier prefix, and the CVSS prefixes are nested.
            optimistic = np.union1d(queues.select(possible, 0), queues.select(possible, 100))
            obligatory = None
            for _, action in queues.choices(certain):
                obligatory = action if obligatory is None else np.intersect1d(obligatory, action)
                if not len(obligatory):
                    break
            certain[obligatory] = True
            possible[optimistic] = day
        if offset % 250 == 0:
            print(f'Prepared quota day {offset + 1}/{len(capacities)}', flush=True)

    warmup = np.where(possible < first_evaluation_day, possible, 0)
    return days, warmup, possible, capacities
