"""Rerank an existing pool or prepend independent identifier candidates."""
import heapq

from vulnasof.matching.candidate_retrieval import ranked_score, tokens
from vulnasof.matching.names import normalize
from vulnasof.matching.recovery_rules import usable_names


def ranking_features(pool, affected):
    """Use usable CNA/ADP names only. Precompute both features for the weight grid."""
    vendor_names = set()
    product_words = []
    for vendor, product in usable_names(affected):
        vendor_names.add(normalize(vendor, True))
        words = tokens(product)
        if words:
            product_words.append(words)
    features = {}
    for triple in pool:
        _, vendor, product = triple
        vendor_equal = normalize(vendor, True) in vendor_names
        product_overlap = 0.0
        if product_words:
            words = tokens(product)
            for source_words in product_words:
                overlap = len(words & source_words) / len(words | source_words)
                product_overlap = max(product_overlap, overlap)
        features[triple] = vendor_equal, product_overlap
    return features


def rerank(pool, features, weights, limit):
    vendor_weight, product_weight = weights
    scores = []
    for triple, score in pool.items():
        vendor, product = features[triple]
        scores.append((triple, score + vendor_weight * vendor + product_weight * product))
    ranked = []
    for triple, _ in heapq.nsmallest(limit, scores, key=ranked_score):
        ranked.append(triple)
    return ranked


def prepend_candidates(source_candidates, ranked, limit):
    return list(dict.fromkeys((*source_candidates, *ranked)))[:limit]


def rerank_saved(retriever, facts, day, current, weights, limit):
    """Use the current top K to skip scoring noncompetitive, unboosted triples."""
    if not usable_names(facts.affected) or not any(weights):
        return current
    pool, scoring_keys = retriever.generate_pool(facts, day)
    current_set = set(current)
    if not current_set.issubset(pool):
        raise ValueError('Saved current candidates differ from the generated pool')
    features = ranking_features(pool, facts.affected)
    competitive = {}
    vendor_weight, product_weight = weights
    for triple, score in pool.items():
        vendor, product = features[triple]
        # Nonnegative boosts cannot place an unboosted triple outside the
        # original top K ahead of any of those K candidates.
        if triple in current_set or vendor_weight * vendor + product_weight * product > 0:
            competitive[triple] = score
    return rerank(retriever.score_candidates(competitive, scoring_keys), features, weights, limit)
