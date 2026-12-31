"""Fixed-design selection and paired publication-week intervals."""
import math

import numpy as np

from vulnasof.evaluation.bootstrap import multinomial_weights


def threshold_selection(scores, threshold):
    return np.isfinite(scores) & (scores >= threshold)


def budget_selection(scores, published, identifiers, effort, oldest_first=True):
    """Select exactly ceil(effort*N), retaining missing scores at the bottom."""
    if not 0 <= effort <= 1:
        raise ValueError('Effort must be in [0, 1]')
    ranking_scores = np.where(np.isfinite(scores), scores, -1)
    publication_order = published if oldest_first else -published
    order = np.lexsort((identifiers, publication_order, -ranking_scores))
    selected = np.zeros(len(scores), dtype=bool)
    selected[order[:math.ceil(effort * len(scores))]] = True
    return selected


def selection_counts(selected, positives):
    selected_count = int(selected.sum())
    positive_count = int(positives.sum())
    captured = int((selected & positives).sum())
    population = len(selected)
    return {'population': population, 'selected': selected_count, 'positives': positive_count,
            'captured': captured, 'coverage': captured / positive_count if positive_count else None,
            'efficiency': captured / selected_count if selected_count else None,
            'effort': selected_count / population if population else None}


def tie_bounds(scores, selected, positives):
    if not selected.any():
        return {'minimum': 0, 'maximum': 0, 'tie_size': 0, 'tie_seats': 0}
    cutoff = float(np.min(scores[selected]))
    above = scores > cutoff
    tied = scores == cutoff
    seats = int(selected.sum() - above.sum())
    positive_above = int((above & positives).sum())
    positive_tied = int((tied & positives).sum())
    return {'cutoff': cutoff, 'tie_size': int(tied.sum()), 'tie_seats': seats,
            'minimum': positive_above + max(0, seats - int(tied.sum()) + positive_tied),
            'maximum': positive_above + min(seats, positive_tied)}


def publication_week_samples(published, draws=10000, seed=20261123):
    weeks = (np.asarray(published, dtype=np.int64) - 1) // 7
    unique, groups = np.unique(weeks, return_inverse=True)
    if not len(unique):
        return None
    weights = multinomial_weights(np.ones(len(unique), dtype=np.int64), draws, seed)
    return unique, groups, weights


def paired_intervals(published, positives, first, second, draws=10000, seed=20261123, week_samples=None):
    """First minus second; fixed saved selections resampled jointly by UTC week.

    All eligible CVEs are resampled, including zero-positive weeks. Undefined
    replicates are omitted and counted, never replaced with zero.
    """
    week_samples = publication_week_samples(published, draws, seed) if week_samples is None else week_samples
    if week_samples is None:
        return None
    unique, groups, weights = week_samples
    columns = np.column_stack((np.ones(len(groups)), positives, first, second,
                               positives & first, positives & second))
    totals = np.zeros((len(unique), 6))
    np.add.at(totals, groups, columns)
    samples = weights @ totals
    intervals = {'draws': draws, 'seed': seed, 'weeks': len(unique), 'direction': 'first minus second'}
    with np.errstate(divide='ignore', invalid='ignore'):
        contrasts = (samples[:, 4] / samples[:, 1] - samples[:, 5] / samples[:, 1],
                     samples[:, 4] / samples[:, 2] - samples[:, 5] / samples[:, 3],
                     (samples[:, 2] - samples[:, 3]) / samples[:, 0])
    for name, contrast in zip(('coverage', 'efficiency', 'effort'), contrasts):
        valid = contrast[np.isfinite(contrast)]
        intervals[name] = {'low': float(np.quantile(valid, .025)) if len(valid) else None,
                           'high': float(np.quantile(valid, .975)) if len(valid) else None,
                           'defined_draws': len(valid)}
    return intervals


def relationship_intervals(first_scores, second_scores, published, first_threshold, second_threshold,
                           draws=10000, seed=20261123):
    """Paired-week bootstrap for complete-case Spearman and binary kappa.

    Weighted midranks exactly represent the duplicated CVEs in a cluster draw,
    without expanding each sample into repeated observations.
    """
    unique_weeks, weeks = np.unique((np.asarray(published) - 1) // 7, return_inverse=True)
    if not len(unique_weeks):
        return None
    _, first_groups = np.unique(first_scores, return_inverse=True)
    _, second_groups = np.unique(second_scores, return_inverse=True)
    first_high = first_scores >= first_threshold
    second_high = second_scores >= second_threshold
    samples = multinomial_weights(np.ones(len(unique_weeks), dtype=np.int64), draws, seed)
    correlations = []
    kappas = []
    for sample in samples:
        weights = sample[weeks]
        population = int(weights.sum())
        first_counts = np.bincount(first_groups, weights=weights)
        second_counts = np.bincount(second_groups, weights=weights)
        first_ranks = (np.cumsum(first_counts) - first_counts / 2)[first_groups] - population / 2
        second_ranks = (np.cumsum(second_counts) - second_counts / 2)[second_groups] - population / 2
        variance = np.sum(weights * first_ranks ** 2) * np.sum(weights * second_ranks ** 2)
        if variance > 0:
            correlations.append(float(np.sum(weights * first_ranks * second_ranks) / np.sqrt(variance)))
        first_share = np.sum(weights * first_high) / population
        second_share = np.sum(weights * second_high) / population
        expected = first_share * second_share + (1 - first_share) * (1 - second_share)
        if expected < 1:
            observed = np.sum(weights * (first_high == second_high)) / population
            kappas.append(float((observed - expected) / (1 - expected)))
    intervals = {'draws': draws, 'seed': seed, 'weeks': len(unique_weeks), 'paired': len(first_scores)}
    for name, values in (('spearman', correlations), ('kappa', kappas)):
        intervals[name] = {'low': float(np.quantile(values, .025)) if values else None,
                           'high': float(np.quantile(values, .975)) if values else None,
                           'defined_draws': len(values)}
    return intervals
