"""Allocate slots between the original CVSS and EPSS orderings."""
from dataclasses import dataclass

import numpy as np

from vulnasof.policies.ranking import publication_priority, score_priority, top_columns


@dataclass(frozen=True)
class DynamicQuota:
    minimum_first_percent: int
    displacement_penalty: float


def candidate_orders(view):
    ties = publication_priority(view)
    score = view.cvss[:, 3]
    return ((view.day - view.published <= 3) & (score >= 90),
            score_priority(score, ties, discrete=True), score_priority(view.epss, ties))


def ranked_prefix(priority, columns, size):
    selected = top_columns(priority, columns, size)
    return selected[np.argsort(-priority[selected])]


def combine(first, regular, capacity):
    rest = regular[~np.isin(regular, first)]
    return np.concatenate((first, rest[:capacity - len(first)]))


def allocate(orders, backlog, known_kev, capacity, quota):
    critical, cvss, epss = orders
    first = ranked_prefix(cvss, backlog[critical[backlog]], capacity)
    # The first K EPSS choices suffice after removing any prefix of at most K.
    regular = ranked_prefix(epss, backlog, capacity)
    if isinstance(quota, int):
        keep = min(len(first), quota * capacity // 100)
        return combine(first[:keep], regular, capacity), keep

    original = combine(first, regular, capacity)
    target = original
    target_keep = len(first)
    best = 0.0
    known_original = int(np.count_nonzero(known_kev[original]))
    min_first = min(len(first), quota.minimum_first_percent * capacity // 100)
    if not np.any(known_kev[regular]) or known_original == len(original):
        return target, target_keep
    for keep in range(len(first) - 1, min_first - 1, -1):
        candidate = combine(first[:keep], regular, capacity)
        extra_kev = int(np.count_nonzero(known_kev[candidate])) - known_original
        displaced = len(original) - np.count_nonzero(np.isin(original, candidate))
        improvement = extra_kev - quota.displacement_penalty * displaced
        if improvement > best:
            target, target_keep, best = candidate, keep, improvement
    return target, target_keep
