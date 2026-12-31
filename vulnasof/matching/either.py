"""Union of the dated NVD and normalized CNA methods."""
from vulnasof.matching.types import Matches


class Either:
    name = 'either'

    def __init__(self, nvd, cna):
        self.nvd = nvd
        self.cna = cna

    def match(self, facts, day):
        nvd = self.nvd.match(facts, day)
        cna = self.cna.match(facts, day)
        return Matches(nvd.products | cna.products, nvd.unknown or cna.unknown)
