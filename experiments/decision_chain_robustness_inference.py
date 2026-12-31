"""Inventory medians, paired contrasts and shared-week bootstrap."""
import numpy as np

from experiments.decision_chain_outcomes import CONTRASTS, TERMINAL_CONTRASTS


POLICIES = ('Two-tier', 'CVSS-any')
CLOCKS = ('dated', 'snapshot')
CORE_MATCHERS = ('either', 'snapshot')
TERMINAL_EFFECTS = (
    TERMINAL_CONTRASTS[0], TERMINAL_CONTRASTS[1], TERMINAL_CONTRASTS[3], TERMINAL_CONTRASTS[4],
)


def arm_names(policy, include_terminal):
    """Return core arms in factorial order, followed by both terminal arms if included."""
    matchers = CORE_MATCHERS + ('terminal',) if include_terminal else CORE_MATCHERS
    arms = []
    for matcher in matchers:
        for clock in CLOCKS:
            arms.append(f'{matcher}/{policy}/{clock}')
    return arms


def metric_coefficients(include_terminal):
    """Map per-arm integer counts to arm values and signed contrast counts."""
    arm_count = 6 if include_terminal else 4
    effects = list(CONTRASTS)
    if include_terminal:
        effects = []
        for name, coefficients in CONTRASTS:
            effects.append((name, coefficients + (0, 0)))
        for name, coefficients in TERMINAL_EFFECTS:
            # The terminal archive orders arms as either, terminal, snapshot.
            effects.append((name, coefficients[:2] + coefficients[4:] + coefficients[2:4]))
    coefficients = np.vstack((np.eye(arm_count, dtype=np.int64), np.array(list(map(lambda pair: pair[1], effects)))))
    return list(map(lambda pair: pair[0], effects)), coefficients


def week_counts(indicators, family, inventories, arms):
    """Build aligned denominator and covered counts indexed by inventory and publication week."""
    weeks = set()
    for inventory in inventories:
        for week, _, _ in indicators.get((family, inventory, arms[0]), {}).values():
            weeks.add(week)
    week_positions = dict(zip(sorted(weeks), range(len(weeks)), strict=True))
    denominators = np.zeros((len(inventories), len(weeks)), dtype=np.int64)
    covered = np.zeros((len(inventories), len(arms), len(weeks)), dtype=np.int64)
    for position, inventory in enumerate(inventories):
        reference = indicators.get((family, inventory, arms[0]), {})
        for week, _, _ in reference.values():
            denominators[position, week_positions[week]] += 1
        for arm_index, arm in enumerate(arms):
            cases = indicators.get((family, inventory, arm), {})
            if cases.keys() != reference.keys():
                raise ValueError(f'Addressable CVEs differ for {family}, {inventory}, {arm}')
            for cve, (week, year, hit) in cases.items():
                if (week, year) != reference[cve][:2]:
                    raise ValueError(f'Publication dates differ for {family}, {inventory}, {cve}')
                covered[position, arm_index, week_positions[week]] += hit
    return denominators, covered


def summarize_family(denominators, numerators, names):
    """Compute equal-inventory medians and signs from integer paired counts."""
    counts = denominators.sum(axis=1)
    eligible = counts > 0
    hits = numerators.sum(axis=2)[eligible]
    medians = np.median(hits / counts[eligible, None], axis=0) if hits.size else [None] * len(names)
    metrics = {}
    for index, (name, median) in enumerate(zip(names, medians, strict=True)):
        column = hits[:, index]
        metrics[name] = {
            'median': float(median) if median is not None else None,
            'positive': int(np.count_nonzero(column > 0)),
            'zero': int(np.count_nonzero(column == 0)),
            'negative': int(np.count_nonzero(column < 0)),
        }
    return {'inventories_with_addressable_kev': int(eligible.sum()), 'metrics': metrics}
