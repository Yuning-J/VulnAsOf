"""Tie-sensitive remediation with the archived score ordering and fixed listed prefix."""
from dataclasses import dataclass, replace
from time import perf_counter

import numpy as np

from experiments.decision_chain_inputs import FIRST, LAST, SAMPLE_FIRST
from experiments.decision_chain_replay import restrict_view, select_for_day
from vulnasof.engine.run import make_run
from vulnasof.policies.ranking import (
    decision_priorities as archived_priorities, publication_priority, score_priority, top_columns,
)

SCORED = ('CVSS-any', 'CVSS-NIST', 'CVSS-CNA', 'Two-tier', 'EPSS')
CONTROLS = ('Newest-first', 'FIFO')
SEEDS = range(20)
BASELINES = ('CVSS-any', 'EPSS', 'Two-tier', *CONTROLS)


def random_ranks(size, seed):
    """The first column in the permutation gets the highest priority."""
    order = np.random.default_rng(seed).permutation(size)
    ranks = np.empty(size, dtype=np.int64)
    ranks[order] = np.arange(size, 0, -1)
    return ranks


def decision_priorities(view, age_days=3, severity=9.0, ties=None, *, archived=None, policies=SCORED):
    """Replace only the additive publication key in the archived unlisted rankings.

    Subtraction leaves a constant within each equal-score block, including the
    archived offset of the first tier. A wider replacement key requires fresh
    spacing between blocks. The KEV-first rankings retain their original keys.
    """
    if archived is None:
        archived = archived_priorities(view, age_days, severity)
    if ties is None or (isinstance(ties, str) and ties == 'newest'):
        return archived
    if isinstance(ties, str):
        if ties != 'oldest':
            raise ValueError(f'Unknown tie rule {ties}')
        key = publication_priority(view, oldest=True)
    else:
        key = ties[view.columns]
    newest = archived['Newest-first']
    fits = int(key.max()) <= int(newest.max())
    priorities = archived.copy()
    for policy in policies:
        blocks = archived[policy] - newest
        priorities[policy] = blocks + key if fits else score_priority(blocks, key)
    return priorities


@dataclass
class Tickets:
    spent: int = 0
    decided: int = 0

    def observe(self, blocks, backlog, chosen):
        """Only the lowest selected score can have an unselected equal."""
        self.spent += len(chosen)
        if blocks is None or not len(chosen) or len(chosen) == len(backlog):
            return
        selected = blocks[chosen]
        cutoff = selected.min()
        tied = int(np.count_nonzero(selected == cutoff))
        if np.count_nonzero(blocks[backlog] == cutoff) > tied:
            self.decided += tied

    @property
    def share(self):
        return self.decided / self.spent if self.spent else None


@dataclass
class Replay:
    policy: str
    rule: str
    seed: int | None
    runs: list
    tickets: Tickets


def batches(policies, templates, size, permutations):
    """Each policy and tie key has independent remediation state."""
    groups = []
    for (rule, seed), names in policies.items():
        arms = []
        for policy in names:
            runs = []
            if templates is None:
                runs.append(make_run(size, policy, 0.15, 'inflow', 'primary', -1))
            else:
                for template in templates:
                    arm = replace(template.arm, policy=policy)
                    runs.append(replace(template, arm=arm, remediation=np.zeros_like(template.remediation)))
            arms.append(Replay(policy, rule, seed, runs, Tickets()))
        groups.append((permutations[seed] if seed is not None else rule, names, arms))
    return groups


def inventory_day(arm, view, priorities, prefix, blocks, positions, active):
    for index, capacity in active:
        run = arm.runs[index]
        queue, chosen = select_for_day(run, view.day, capacity, positions, view.kev, priorities,
                                       listed_priorities=prefix)
        if not len(chosen):
            continue
        chosen = positions[run.columns[chosen]]
        chosen = chosen[~view.kev[chosen]]
        if blocks is None or not len(chosen):
            arm.tickets.spent += len(chosen)
            continue
        eligible = positions[run.columns[queue]]
        arm.tickets.observe(blocks, eligible[~view.kev[eligible]], chosen)


def catalogue_day(arm, view, priorities, prefix, blocks, capacity):
    run, = arm.runs
    remaining = run.remediation_days[view.columns] == 0
    listed = top_columns(prefix, np.flatnonzero(remaining & view.kev), capacity)
    backlog = np.flatnonzero(remaining & ~view.kev)
    chosen = top_columns(priorities[arm.policy], backlog, capacity - len(listed))
    arm.tickets.observe(blocks, backlog, chosen)
    run.remediation_days[view.columns[listed]] = view.day
    run.remediation_days[view.columns[chosen]] = view.day


def replay_batch(reader, policies, permutations, *, templates=None, capacities=None):
    """Share each daily view and its archived rankings across all arms in a pass."""
    started = perf_counter()
    reader.reset()
    size = len(reader.listings)
    groups = batches(policies, templates, size, permutations)
    if templates is not None:
        first = FIRST
        relevant = np.zeros(size, dtype=bool)
        positions = np.full(size, -1, dtype=np.int32)
        for run in templates:
            relevant[run.columns[run.entries > 0]] = True
    else:
        first = SAMPLE_FIRST
        relevant = reader.catalog['published'] >= first
    shared = 0.0
    for offset, day in enumerate(range(first, LAST + 1)):
        start_common = perf_counter()
        if templates is not None:
            active = []
            for index, run in enumerate(templates):
                if run.tickets[offset]:
                    active.append((index, int(run.tickets[offset])))
            if not active:
                continue
        elif not capacities[offset]:
            continue
        view = restrict_view(reader.view(day), relevant)
        if not len(view.columns):
            continue
        if templates is not None:
            positions.fill(-1)
            positions[view.columns] = np.arange(len(view.columns))
        archived = decision_priorities(view)
        blocks = dict.fromkeys(CONTROLS)
        for name in SCORED:
            blocks[name] = archived[name] - archived['Newest-first']
        prefix = archived['Two-tier']
        shared += perf_counter() - start_common
        for key, names, arms in groups:
            ranked = decision_priorities(view, ties=key, archived=archived, policies=names)
            for arm in arms:
                if templates is not None:
                    inventory_day(arm, view, ranked, prefix, blocks[arm.policy], positions, active)
                else:
                    catalogue_day(arm, view, ranked, prefix, blocks[arm.policy], int(capacities[offset]))
        if offset % 250 == 0:
            print(f'{day - first + 1}/{LAST - first + 1} days, {perf_counter() - started:.1f}s', flush=True)
    results = []
    for _, _, arms in groups:
        results.extend(arms)
    return results, {'elapsed': perf_counter() - started, 'shared': shared}
