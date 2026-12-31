"""Cache the frozen Stage-3 alias votes without changing consensus."""
from collections import Counter

from vulnasof.matching.learned_alias import LearnedAliases


class UnanimousAliases(LearnedAliases):
    """Reuse monthly vote totals for the fixed unanimity setting."""

    def __init__(self, observations, minimum_support, confidence):
        if confidence != 1 or any(item.published > item.day for item in observations):
            raise ValueError('The alias cache requires unanimity and observations from publication onward')
        super().__init__(observations, minimum_support, confidence)
        self.tally_boundary = 0
        self.tallies = {}

    def lookup(self, key, day, identifier=''):
        """Return the unanimously supported products after excluding the query CVE."""
        self.advance(day)
        if self.tally_boundary != self.boundary:
            self.tallies.clear()
            self.tally_boundary = self.boundary
        votes = self.votes.get(key, {})
        if key not in self.tallies:
            counts = Counter()
            # The observation bound is strictly before the query month. Every
            # contributor with an active vote has therefore already published.
            for _, products in votes.values():
                counts[products] += 1
            self.tallies[key] = counts
        counts = self.tallies[key]
        if len(counts) > 2:
            return frozenset()
        own_vote = votes.get(identifier)
        own_products = own_vote[1] if own_vote else None
        consensus = frozenset()
        for products, count in counts.items():
            support = count - (products == own_products)
            if 0 < support < self.minimum_support or (support > 0 and consensus):
                return frozenset()
            if support >= self.minimum_support:
                consensus = products
        return consensus
