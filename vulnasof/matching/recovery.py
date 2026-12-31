"""Dated CNA recovery, deterministic rule ablations, and learned aliases."""
from vulnasof.matching.dictionary import ProductDictionary
from vulnasof.matching.names import normalize
from vulnasof.matching.recovery_rules import product_key, usable_names
from vulnasof.matching.types import Matches


class RecoveryMatcher:
    name = 'learned-alias'

    def __init__(self, dictionary, aliases, threshold=0.85, prefix=True, qualifiers=True, firmware=True):
        self.dictionary = dictionary
        self.aliases = aliases
        self.threshold = threshold
        self.prefix = prefix
        self.qualifiers = qualifiers
        self.firmware = firmware
        entries = []
        self.originals = {}
        self.firmware_models = {}
        for triple, created in dictionary.entries.items():
            part, vendor, product = triple
            key = product_key(vendor, product, prefix, qualifiers)
            transformed = (part, vendor, key)
            self.originals.setdefault(transformed, []).append(triple)
            entries.append((transformed, created))
            if part == 'o':
                self.firmware_models.setdefault((vendor, product_key(vendor, product)), []).append(triple)
        # Colliding transformed names must keep the earliest creation date.
        earliest = {}
        for triple, created in entries:
            earliest[triple] = min(created, earliest.get(triple, created))
        self.transformed = ProductDictionary(earliest)

    def match_names(self, names, day, identifier=''):
        if self.aliases is not None and not identifier:
            raise ValueError('Alias inference needs the CVE key for self-exclusion')
        products = set()
        for vendor, product in usable_names(names):
            alias = frozenset()
            if self.aliases is not None:
                alias = self.aliases.lookup((normalize(vendor, True), normalize(product)), day, identifier)
            available = set()
            for triple in alias:
                if self.dictionary.entries.get(triple, day + 1) <= day:
                    available.add(triple)
            if available:
                products.update(available)
                continue
            key = product_key(vendor, product, self.prefix, self.qualifiers)
            for transformed in self.transformed.normalized_matches(vendor, key, day, self.threshold):
                for triple in self.originals[transformed]:
                    if self.dictionary.entries[triple] <= day:
                        products.add(triple)
        if self.firmware:
            for triple in tuple(products):
                part, vendor, product = triple
                if part != 'h':
                    continue
                replacements = self.firmware_models.get((vendor, product_key(vendor, product)), ())
                for firmware in replacements:
                    if self.dictionary.entries[firmware] <= day:
                        products.discard(triple)
                        products.add(firmware)
        return frozenset(products)

    def match(self, facts, day):
        return Matches(self.match_names(facts.affected, day, getattr(facts, 'identifier', '')), facts.affected is None)
