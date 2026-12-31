"""Monthly frozen alias votes with strict pre-month visibility and self exclusion."""
from collections import Counter
from datetime import date


class LearnedAliases:
    def __init__(self, observations, minimum_support=2, confidence=0.9):
        self.observations = observations
        self.minimum_support = minimum_support
        self.confidence = confidence
        self.position = 0
        self.boundary = 0
        self.votes = {}

    def advance(self, day):
        """Use only observations strictly before the query month's first day."""
        calendar_day = date.fromordinal(day)
        boundary = date(calendar_day.year, calendar_day.month, 1).toordinal()
        if boundary < self.boundary:
            self.position = 0
            self.votes = {}
        self.boundary = boundary
        while self.position < len(self.observations):
            observation = self.observations[self.position]
            if observation.day >= boundary:
                break
            votes = self.votes.setdefault(observation.key, {})
            if observation.products:
                votes[observation.identifier] = (observation.published, observation.products)
            else:
                votes.pop(observation.identifier, None)
            self.position += 1

    def lookup(self, key, day, identifier=''):
        """Return a consensus target set, excluding the evaluated CVE's own vote."""
        self.advance(day)
        counts = Counter()
        for contributor, (published, products) in self.votes.get(key, {}).items():
            if contributor != identifier and published < day:
                counts[products] += 1
        if not counts:
            return frozenset()
        products, support = counts.most_common(1)[0]
        if support < self.minimum_support or support / counts.total() < self.confidence:
            return frozenset()
        return products
