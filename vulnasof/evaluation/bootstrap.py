"""Paired CVE, publication-week and inventory bootstrap intervals."""
import numpy as np


class UndefinedCoverageResample(ValueError):
    """A bootstrap draw cannot estimate coverage without addressable labels."""


def multinomial_weights(multiplicities, draws, seed):
    """Resample units with replacement, counting each distinct group per draw.

    The array's order fixes the group order passed to the seeded generator.
    """
    population = int(multiplicities.sum())
    generator = np.random.default_rng(seed)
    return generator.multinomial(population, multiplicities / population, size=draws)


def paired_interval(differences, addressable, publication_days, metric, unit, draws, seed,
                    *, quantiles=(0.025, 0.975)):
    """Resample labelled CVEs or their Monday-based publication weeks.

    Coverage differences use an addressable denominator; exposure uses all labelled
    CVEs. Return percentile intervals and a centered two-sided bootstrap p value.
    Draws without an addressable CVE raise rather than silently disappearing.
    """
    if draws <= 0 or len(differences) == 0:
        raise ValueError('Bootstrap requires positive draws and a nonempty cohort')
    denominators = addressable.astype(float) if metric == 'coverage' else np.ones(len(differences))
    numerators = differences * denominators
    if np.sum(denominators) == 0:
        raise ValueError('No addressable labels for coverage contrast')
    if unit == 'week':
        _, groups = np.unique((publication_days - 1) // 7, return_inverse=True)
        numerator_totals = np.bincount(groups, weights=numerators)
        denominator_totals = np.bincount(groups, weights=denominators)
    elif unit == 'cve':
        numerator_totals = numerators
        denominator_totals = denominators
    else:
        raise ValueError(f'Unknown bootstrap unit: {unit}')
    generator = np.random.default_rng(seed)
    estimates = np.empty(draws)
    count = len(numerator_totals)
    point = float(np.sum(numerators) / np.sum(denominators))
    for start in range(0, draws, 256):
        stop = min(start + 256, draws)
        indices = generator.integers(count, size=(stop - start, count))
        sampled_denominators = np.sum(denominator_totals[indices], axis=1)
        if np.any(sampled_denominators == 0):
            raise UndefinedCoverageResample('Bootstrap draw has no addressable labels')
        estimates[start:stop] = np.sum(numerator_totals[indices], axis=1) / sampled_denominators
    lower, upper = np.quantile(estimates, quantiles)
    probability = (1 + np.count_nonzero(np.abs(estimates - point) >= abs(point))) / (draws + 1)
    return point, float(lower), float(upper), float(probability)


def draw_medians(denominators, numerators, inventory_indices, week_weights):
    """Return medians and number of sampled inventory entries with an addressable CVE."""
    case_counts = denominators @ week_weights
    eligible = inventory_indices[case_counts[inventory_indices] > 0]
    if not len(eligible):
        return None, 0
    hits = numerators @ week_weights
    return np.median(hits[eligible] / case_counts[eligible, None], axis=0), len(eligible)


def two_stage_inventory_bootstrap(denominators, numerators, draws, seed):
    """Use one week sample per draw across all inventories, policies and metrics."""
    generator = np.random.default_rng(seed)
    inventory_count, week_count = denominators.shape
    estimates = np.empty((draws, numerators.shape[1]))
    sizes = np.empty(draws, dtype=np.int64)
    for index in range(draws):
        inventory_indices = generator.integers(inventory_count, size=inventory_count)
        week_indices = generator.integers(week_count, size=week_count)
        multiplicities = np.bincount(week_indices, minlength=week_count)
        medians, size = draw_medians(denominators, numerators, inventory_indices, multiplicities)
        if medians is None:
            raise ValueError(f'Family median is undefined in bootstrap draw {index + 1}')
        estimates[index] = medians
        sizes[index] = size
    return estimates, sizes


def holm_adjust(probabilities):
    order = np.argsort(probabilities)
    adjusted = np.empty(len(probabilities))
    previous = 0.0
    for rank, position in enumerate(order):
        previous = max(previous, min(1.0, probabilities[position] * (len(order) - rank)))
        adjusted[position] = previous
    return adjusted
