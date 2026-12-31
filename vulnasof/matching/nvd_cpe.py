"""Vulnerable product triples in the dated NVD configurations."""
from vulnasof.matching.types import Matches


class NvdCpe:
    name = 'nvd-cpe'

    def match(self, facts, day):
        return Matches(facts.configurations or frozenset(), facts.configurations is None)
