"""Deterministic top-20 retrieval over creation-dated CPE product triples."""
from collections import Counter, defaultdict
from functools import lru_cache
import heapq
import re

from vulnasof.matching.description_candidates import extract_mentions, mention_names
from vulnasof.matching.names import normalize, similarity
from vulnasof.matching.recovery_rules import product_key, usable_names


def tokens(text):
    words = set()
    for word in re.findall(r'[^\W_]+', text.casefold()):
        if len(word) >= 2 and word not in ('the', 'and', 'for', 'with', 'before', 'version', 'versions', 'vulnerability', 'allows', 'remote', 'attackers', 'arbitrary', 'code', 'execution', 'denial', 'service', 'affected', 'through', 'this', 'that', 'from', 'could', 'which', 'when'):
            words.add(word)
    return words


def trigrams(text):
    grams = set()
    for position in range(max(0, len(text) - 2)):
        grams.add(text[position:position + 3])
    return grams


def ranked_score(candidate):
    return -round(candidate[1], 12), candidate[0]


@lru_cache(maxsize=300000)
def product_similarity(source, target):
    if len(source) < len(target):
        return similarity(target, source)
    return similarity(source, target)


class CandidateRetriever:
    """Rank lexical candidates plus dated learned matches; no truth or KEV labels.

    Fixed retrieval settings: 400 lexical pool, 0.15 trigram overlap weight,
    20 final triples. No corpus-frequency statistics from future entries.
    """
    def __init__(self, dictionary, recovery, limit=20, pool_size=400):
        self.dictionary = dictionary
        self.recovery = recovery
        self.limit = limit
        self.pool_size = pool_size
        self.words = defaultdict(set)
        self.grams = defaultdict(set)
        self.product_names = {}
        self.vendor_names = {}
        self.query_cache = {}
        for triple in dictionary.entries:
            vendor, product = triple[1:]
            self.product_names[triple] = product_key(vendor, product)
            self.vendor_names[triple] = normalize(vendor, True)
            for word in tokens(vendor + ' ' + product):
                self.words[word].add(triple)
            for gram in trigrams(self.product_names[triple]):
                self.grams[gram].add(triple)

    def retrieve(self, facts, day):
        query = (day, tuple(facts.affected or ()), facts.description, facts.identifier)
        if query in self.query_cache:
            return list(self.query_cache[query])
        rankings = self.score_pool(facts, day)
        candidates = []
        for triple, score in heapq.nsmallest(self.limit, rankings.items(), key=ranked_score):
            candidates.append(triple)
        self.query_cache[query] = tuple(candidates)
        return candidates

    def score_pool(self, facts, day):
        """Return original scores for the lexical pool and dated recovery insertions."""
        pool, scoring_keys = self.generate_pool(facts, day)
        return self.score_candidates(pool, scoring_keys)

    def generate_pool(self, facts, day):
        """Generate the rankable pool and distinct keys for product similarity."""
        names = usable_names(facts.affected)
        mentions = extract_mentions(facts.description)
        query_names = list(names)
        query_names.extend(mention_names(mentions))
        query_keys = []
        distinct_keys = set()
        scoring_keys = []
        for vendor, product in query_names:
            key = (normalize(vendor, True), product_key(vendor, product))
            query_keys.append(key)
            if key not in distinct_keys:
                distinct_keys.add(key)
                scoring_keys.append(key)
        text = facts.description or ''
        query_words = tokens(text[:800])
        for vendor, product in names:
            query_words.update(tokens(vendor + ' ' + product))
        scores = Counter()
        for word in sorted(query_words):
            scores.update(self.words.get(word, ()))
        lexical_scores = []
        for triple, score in scores.items():
            if self.dictionary.entries[triple] <= day:
                lexical_scores.append(score)
        lexical_floor = 0
        if len(lexical_scores) >= self.pool_size:
            lexical_floor = heapq.nlargest(self.pool_size, lexical_scores)[-1]
        gram_ceiling = 0.15 * sum(bool(trigrams(product_name)) for vendor_key, product_name in query_keys)
        eligible = None
        if lexical_floor > gram_ceiling + 1e-12:
            eligible = set()
            # A product below this bound cannot enter the lexical pool even
            # with perfect overlap on every query; exclude it before counting.
            for triple, score in scores.items():
                if self.dictionary.entries[triple] <= day and score + gram_ceiling + 1e-12 >= lexical_floor:
                    eligible.add(triple)
        for vendor_key, product_name in query_keys:
            grams = trigrams(product_name)
            overlaps = Counter()
            for gram in grams:
                postings = self.grams.get(gram, set())
                if eligible is not None:
                    postings = postings & eligible
                overlaps.update(postings)
            weight = 0.15 / max(1, len(grams))
            for triple, count in overlaps.items():
                scores[triple] += count * weight
        available_scores = []
        for triple, score in scores.items():
            if self.dictionary.entries[triple] <= day:
                available_scores.append((triple, score))
        pool = heapq.nsmallest(self.pool_size, available_scores, key=ranked_score)
        rankings = dict(pool)
        recovered = self.recovery.match_names(query_names, day, facts.identifier)
        for triple in recovered:
            rankings[triple] = rankings.get(triple, 0) + 10
        return rankings, scoring_keys

    def score_candidates(self, pool, scoring_keys):
        """Apply the original name scores to the supplied subset of the pool."""
        rankings = {}
        for triple, initial_score in pool.items():
            best = 0.0
            target = self.product_names[triple]
            for vendor_key, product_name in scoring_keys:
                vendor_score = self.vendor_names[triple] == vendor_key
                longest = max(len(product_name), len(target))
                length_bound = min(len(product_name), len(target)) / longest if longest else 1
                if 3 * vendor_score + 5 * length_bound <= best:
                    continue
                product_score = product_similarity(product_name, target)
                best = max(best, 3 * vendor_score + 5 * product_score)
            rankings[triple] = initial_score + best
        return rankings
