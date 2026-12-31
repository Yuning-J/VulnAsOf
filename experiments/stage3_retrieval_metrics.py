"""Development ranking counts and held-out paired CVE recall."""
from collections import Counter
from fractions import Fraction

import numpy as np

from vulnasof.evaluation.bootstrap import multinomial_weights
from vulnasof.matching.names import normalize

MISS_CLASSES = ('no_dated_dictionary_target', 'never_in_pool', 'in_pool_below_20')


def count_retrieval(counts, truth, original, ranked):
    before = truth & set(original)
    after = truth & set(ranked)
    counts['eligible'] += 1
    counts['truth_products'] += len(truth)
    counts['hit_cves'] += bool(after)
    counts['true_products'] += len(after)
    counts['gained_cves'] += bool(after and not before)
    counts['displaced_hit_cves'] += bool(before and not after)
    counts['added_true_products'] += len(after - before)
    counts['displaced_true_products'] += len(before - after)


def summarize_retrieval(counts):
    columns = ('eligible', 'truth_products', 'hit_cves', 'true_products', 'gained_cves',
               'displaced_hit_cves', 'added_true_products', 'displaced_true_products')
    summary = {}
    for column in columns:
        summary[column] = counts[column]
    summary['net_cves'] = counts['gained_cves'] - counts['displaced_hit_cves']
    summary['candidate_recall'] = counts['hit_cves'] / counts['eligible']
    summary['micro_product_recall'] = counts['true_products'] / counts['truth_products']
    return summary


def extension_counts(truth, identifiers):
    pairs = set()
    for _, vendor, product in truth:
        pairs.add((normalize(vendor, True), normalize(product)))
    cpe_hits = truth & identifiers.cpe_extensions
    package_hits = pairs & identifiers.package_extensions
    return {
        'cpe_cves': bool(identifiers.cpe_extensions), 'cpe_product_cve_pairs': len(identifiers.cpe_extensions),
        'cpe_hit_cves': bool(cpe_hits), 'cpe_true_product_cve_pairs': len(cpe_hits),
        'package_cves': bool(identifiers.package_extensions), 'package_identity_cve_pairs': len(identifiers.package_extensions),
        'package_hit_cves': bool(package_hits), 'package_true_identity_cve_pairs': len(package_hits),
        'either_extension_cves': bool(identifiers.cpe_extensions or identifiers.package_extensions),
        'either_extension_hit_cves': bool(cpe_hits or package_hits),
    }


def miss_class(available, pool, hits):
    if hits:
        return None
    if not available:
        return MISS_CLASSES[0]
    if not available.intersection(pool):
        return MISS_CLASSES[1]
    return MISS_CLASSES[2]


def paired_summary(patterns, draws, seed):
    vectors = np.asarray(sorted(patterns), dtype=np.int64)
    multiplicities = np.asarray(list(map(patterns.__getitem__, map(tuple, vectors))))
    eligible = int(multiplicities.sum())
    # Multiplicity-based sampling is exactly CVE resampling for these statistics.
    current_hits = vectors[:, 0] > 0
    chosen_hits = vectors[:, 1] > 0
    columns = np.column_stack((current_hits, chosen_hits, vectors))
    current_cves, chosen_cves, current_products, chosen_products, products = multiplicities @ columns
    sampled = multinomial_weights(multiplicities, draws, seed) @ columns
    candidate_delta = (sampled[:, 1] - sampled[:, 0]) / eligible
    product_delta = (sampled[:, 3] - sampled[:, 2]) / sampled[:, 4]
    return {
        'eligible': eligible, 'truth_products': int(products),
        'current_hit_cves': int(current_cves), 'chosen_hit_cves': int(chosen_cves),
        'current_true_products': int(current_products), 'chosen_true_products': int(chosen_products),
        'gained_cves': int(multiplicities[chosen_hits & ~current_hits].sum()),
        'displaced_hit_cves': int(multiplicities[current_hits & ~chosen_hits].sum()),
        'current_candidate_recall': current_cves / eligible, 'chosen_candidate_recall': chosen_cves / eligible,
        'candidate_delta': (chosen_cves - current_cves) / eligible,
        'candidate_ci95': list(np.quantile(candidate_delta, (0.025, 0.975))),
        'current_micro_product_recall': current_products / products,
        'chosen_micro_product_recall': chosen_products / products,
        'micro_product_delta': (chosen_products - current_products) / products,
        'micro_product_ci95': list(np.quantile(product_delta, (0.025, 0.975))),
    }


def passes_kit_gate(pooled_kev, minimum_pp):
    hits = pooled_kev['chosen_hit_cves'] - pooled_kev['current_hit_cves']
    return Fraction(hits * 100, pooled_kev['eligible']) >= Fraction(str(minimum_pp))


def summarize_misses(counts, expected):
    summary = {}
    for reason in (*MISS_CLASSES, 'unclassified_retrieval_miss'):
        summary[reason] = counts[reason]
    summary['unclassified_retrieval_miss'] += expected - sum(summary.values())
    if summary['unclassified_retrieval_miss'] < 0:
        raise ValueError(f'Miss classes overlap: {Counter(summary)}')
    return summary
