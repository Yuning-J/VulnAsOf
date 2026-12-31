"""Vendor grouping followed by thresholded best Levenshtein product ties."""
from vulnasof.matching.types import Matches


class CnaNormalised:
    name = 'cna-normalised'

    def __init__(self, dictionary, threshold):
        self.dictionary = dictionary
        self.threshold = threshold

    def match(self, facts, day):
        products = set()
        for vendor, product in facts.affected or ():
            products.update(self.dictionary.normalized_matches(vendor, product, day, self.threshold))
        return Matches(frozenset(products), facts.affected is None)
