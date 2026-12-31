"""Literal lower-case CNA/ADP name matching to creation-dated CPE names."""
from vulnasof.matching.types import Matches


class CnaExact:
    name = 'cna-exact'

    def __init__(self, dictionary):
        self.dictionary = dictionary

    def match(self, facts, day):
        products = set()
        for vendor, product in facts.affected or ():
            for triple, created in self.dictionary.exact.get((vendor.lower(), product.lower()), ()):
                if created <= day:
                    products.add(triple)
        return Matches(frozenset(products), facts.affected is None)
