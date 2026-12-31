"""Paired family summaries for the dated rankings and both allowances."""
import numpy as np

from experiments.decision_chain_inputs import SEED
from experiments.decision_chain_robustness_inference import (
    POLICIES, arm_names, metric_coefficients, summarize_family, week_counts,
)
from vulnasof.evaluation.bootstrap import two_stage_inventory_bootstrap

DRAW_COUNT = 10_000
DATED_POLICIES = ('FIFO', 'Newest-first', 'CVSS-any', 'EPSS', 'LEV', 'SSVC-then-EPSS', 'Two-tier')
MATCHERS = ('either', 'terminal', 'snapshot')
PRIMARY = 'primary'
FIXED = 'pre_replay'
FOLLOW_UP = 60


def kendall_tau_b(qualities, effects):
    """Return tie-adjusted Kendall association along the final axis."""
    first, second = np.triu_indices(qualities.shape[-1], k=1)
    quality_signs = np.sign(qualities[..., first] - qualities[..., second])
    effect_signs = np.sign(effects[..., first] - effects[..., second])
    concordance = (quality_signs * effect_signs).sum(axis=-1)
    quality_pairs = np.count_nonzero(quality_signs, axis=-1)
    effect_pairs = np.count_nonzero(effect_signs, axis=-1)
    scale = np.sqrt(quality_pairs * effect_pairs)
    return np.divide(concordance, scale, out=np.full(np.shape(scale), np.nan), where=scale > 0)


def percentile_interval(draws):
    """Return the 95% linear percentile interval."""
    return np.quantile(draws, (0.025, 0.975), axis=0).tolist()


def summarize_intervals(denominators, numerators, names):
    """Calculate paired medians, exact signs and aligned bootstrap intervals."""
    summary = summarize_family(denominators, numerators, names)
    draws, sizes = two_stage_inventory_bootstrap(denominators, numerators, DRAW_COUNT, SEED)
    lower, upper = percentile_interval(draws)
    for metric, left, right in zip(summary['metrics'].values(), lower, upper, strict=True):
        metric['interval_95'] = [left, right]
    summary['publication_weeks'] = denominators.shape[1]
    summary['draws_with_dropped_entries'] = int(np.count_nonzero(sizes < len(denominators)))
    return summary, draws


def rankings_summary(indicators, inventories):
    """Compare seven dated policies on the same week and inventory draws."""
    names = []
    numerators = []
    denominators = None
    columns_by_policy = {}
    timing_counts = {}
    coefficients = np.array(((1, 0, 0), (0, 1, 0), (0, 0, 1), (-1, 1, 0), (-1, 0, 1)))
    for policy, clock in (*zip(DATED_POLICIES, ('dated',) * len(DATED_POLICIES)), ('Two-tier', 'snapshot')):
        label = f'{policy}/{clock}'
        arms = []
        for matcher in MATCHERS:
            arms.append(f'{matcher}/{policy}/{clock}')
        policy_denominators, covered = week_counts(indicators, PRIMARY, inventories, arms)
        if denominators is None:
            denominators = policy_denominators
        elif not np.array_equal(denominators, policy_denominators):
            raise ValueError(f'Addressable week counts differ for {label}')
        counts = coefficients @ covered
        timing_counts[label] = counts[:, 3, :]
        numerators.append(counts)
        columns_by_policy[label] = len(names)
        for metric in (*MATCHERS, 'm_term', 'm_oracle'):
            names.append(f'{label}/{metric}')

    comparison = 'CVSS-any minus Two-tier, dated m_term'
    timing_difference = timing_counts['CVSS-any/dated'] - timing_counts['Two-tier/dated']
    numerators.append(timing_difference[:, None, :])
    names.append(comparison)
    summary, draws = summarize_intervals(denominators, np.concatenate(numerators, axis=1), names)
    points = np.fromiter(map(read_median, summary['metrics'].values()), dtype=float)
    # The snapshot reference occupies columns 35–39 and stays outside the association.
    dated_starts = np.arange(len(DATED_POLICIES)) * len(coefficients)
    associations = {}
    for metric, offset in (('m_term', 3), ('m_oracle', 4)):
        point = kendall_tau_b(points[dated_starts + 2], points[dated_starts + offset])
        tau = kendall_tau_b(draws[:, dated_starts + 2], draws[:, dated_starts + offset])
        defined = np.isfinite(tau)
        associations[metric] = {
            'estimate': float(point) if np.isfinite(point) else None,
            'interval_95': percentile_interval(tau[defined]) if defined.any() else None,
            'positive_draws': int(np.count_nonzero(tau > 0)),
            'positive_share_all_draws': float(np.count_nonzero(tau > 0) / DRAW_COUNT),
            'undefined_draws': int(np.count_nonzero(~defined)),
        }
    return {'by_policy': columns_by_policy, **summary, 'tau_b': associations,
            'addressable_pairs': int(denominators.sum()), 'comparison': comparison}


def read_median(metric):
    return metric['median']


def bootstrap_pair_counts(denominators):
    """Count inventory–CVE pairs with multiplicity on the same seeded draws as the medians."""
    generator = np.random.default_rng(SEED)
    inventory_count, week_count = denominators.shape
    pair_counts = np.empty(DRAW_COUNT, dtype=np.int64)
    for draw in range(DRAW_COUNT):
        inventories = generator.integers(inventory_count, size=inventory_count)
        weeks = generator.integers(week_count, size=week_count)
        week_weights = np.bincount(weeks, minlength=week_count)
        inventory_weights = np.bincount(inventories, minlength=inventory_count)
        pair_counts[draw] = inventory_weights @ denominators @ week_weights
    return pair_counts


def factorial_summary(indicators, family, inventories, *, follow_up=False):
    """Summarize the Two-tier and CVSS-any factorials and available terminal contrasts."""
    names = []
    numerators = []
    denominators = None
    for policy in POLICIES:
        has_terminal = policy == 'Two-tier'
        arms = arm_names(policy, has_terminal)
        effect_names, coefficients = metric_coefficients(has_terminal)
        if has_terminal:
            keep = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12]
            coefficients = coefficients[keep]
            effect_names = effect_names[:5] + [effect_names[6]]
        has_dated_cvss_terminal = follow_up and family == PRIMARY and policy == 'CVSS-any'
        if has_dated_cvss_terminal:
            arms.append('terminal/CVSS-any/dated')
            coefficients = np.pad(coefficients, ((0, 0), (0, 1)))
            coefficients = np.vstack((coefficients, (-1, 0, 0, 0, 1)))
            effect_names.append('field_timing_r_dated')
        policy_denominators, covered = week_counts(indicators, family, inventories, arms)
        if denominators is None:
            denominators = policy_denominators
        elif not np.array_equal(denominators, policy_denominators):
            raise ValueError(f'Addressable week counts differ for {family}/{policy}')
        if has_dated_cvss_terminal:
            arms.pop()
        for metric in (*arms, *effect_names):
            names.append(f'{policy}:{metric}')
        numerators.append(coefficients @ covered)

    summary, _ = summarize_intervals(denominators, np.concatenate(numerators, axis=1), names)
    summary['addressable_pairs'] = int(denominators.sum())
    if follow_up:
        summary['addressable_pairs_interval_95'] = percentile_interval(bootstrap_pair_counts(denominators))
        distinct_cves = set()
        for inventory in inventories:
            distinct_cves.update(indicators.get((family, inventory, 'either/Two-tier/dated'), {}))
        summary['distinct_addressable_cves'] = len(distinct_cves)
    return summary
