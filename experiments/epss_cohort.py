"""Publication-cohort EPSS priorities and dated-only inventory replay."""
import numpy as np

from experiments.decision_chain_inputs import FIRST, LAST
from experiments.decision_chain_replay import restrict_view, select_for_day
from vulnasof.policies.ranking import decision_priorities as native_priorities
from vulnasof.policies.ranking import score_priority

COHORT_POLICIES = ('EPSS-cohort', 'EPSS-cohort-day')


def midrank_percentiles(scores, groups):
    """Give each tie block (number below + half tied) / scored group size."""
    cohort_percentiles = np.full(len(scores), -1.0)
    scored = np.flatnonzero(scores >= 0)
    if not len(scored):
        return cohort_percentiles
    ordered = scored[np.lexsort((scores[scored], groups[scored]))]
    values = scores[ordered]
    cohorts = groups[ordered]
    new_group = cohorts[1:] != cohorts[:-1]
    group_edges = np.r_[0, np.flatnonzero(new_group) + 1, len(ordered)]
    tie_edges = np.r_[0, np.flatnonzero(new_group | (values[1:] != values[:-1])) + 1, len(ordered)]
    # Each tie belongs to exactly one group, including ties that span several publication days.
    group_index = np.searchsorted(group_edges, tie_edges[:-1], side='right') - 1
    below = tie_edges[:-1] - group_edges[group_index]
    tied = np.diff(tie_edges)
    percentiles = (below + 0.5 * tied) / np.diff(group_edges)[group_index]
    cohort_percentiles[ordered] = np.repeat(percentiles, tied)
    return cohort_percentiles


def decision_priorities(view, age_days, severity, *, file_present=True, relevant=None):
    """Rank against the full active catalogue before selecting inventory columns."""
    subset = view if relevant is None else restrict_view(view, relevant)
    priorities = native_priorities(subset, age_days, severity)
    ties = priorities['Newest-first']
    for name, groups in zip(COHORT_POLICIES, ((view.published - 1) // 7, view.published), strict=True):
        if file_present:
            scores = midrank_percentiles(view.epss, groups)
            if relevant is not None:
                scores = scores[relevant[view.columns]]
            native = score_priority(scores, ties)
        else:
            native = ties
        priorities[name] = native
        priorities['KEV-first-' + name] = native + subset.kev * (int(native.max()) + 1)
    return priorities


def replay_dated(reader, runs, *, cohort=False):
    """Use the archive's allocation and listed prefix without constructing any snapshot scores."""
    reader.reset()
    relevant = np.zeros(len(reader.listings), dtype=bool)
    by_offset = []
    for _ in range(LAST - FIRST + 1):
        by_offset.append([])
    for run in runs:
        if run.arm.clock != 'dated' or run.arm.carry_over or run.audit:
            raise ValueError('Expected unaudited dated runs with expiring allowances')
        relevant[run.columns[run.entries > 0]] = True
        for offset in np.flatnonzero(run.tickets):
            by_offset[offset].append(run)
    positions = np.full(len(relevant), -1, dtype=np.int32)
    missing = []
    for offset, active in enumerate(by_offset):
        day = FIRST + offset
        metadata = reader.epss_metadata[day - reader.manifest['first_day']]
        if metadata['day'] != day or metadata['source_day'] > day:
            raise ValueError('Invalid dated EPSS file metadata')
        present = metadata['source_day'] == day
        if not present:
            missing.append(day)
        if not active:
            continue
        view = reader.view(day)
        subset = restrict_view(view, relevant)
        if not len(subset.columns):
            continue
        positions.fill(-1)
        positions[subset.columns] = np.arange(len(subset.columns))
        if cohort:
            priorities = decision_priorities(view, 3, 9.0, file_present=present, relevant=relevant)
        else:
            priorities = native_priorities(subset, 3, 9.0)
        for run in active:
            prefix = priorities.get(run.arm.listed_policy)
            select_for_day(run, day, int(run.tickets[offset]), positions, subset.kev, priorities,
                           listed_priorities=prefix)
        if offset % 100 == 0:
            print(f'Dated replay day {offset + 1}/{len(by_offset)}', flush=True)
    return missing
