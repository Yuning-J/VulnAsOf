"""Creation-dated product dictionary with exact and vendor-blocked fuzzy indexes."""
from collections import defaultdict

from vulnasof.matching.names import normalize, similarity


class ProductDictionary:
    """Index (product triple, first creation day); retain deprecated names.

    Candidate caching is independent of evaluation day. Creation filters are
    applied before selecting best ties, so future names cannot suppress old ones.
    """
    def __init__(self, entries, minimum_threshold=0.8):
        self.entries = dict(entries)
        self.minimum_threshold = minimum_threshold
        self.exact = defaultdict(list)
        self.groups = {}
        self.candidate_cache = {}
        for triple, created in self.entries.items():
            part, vendor, product = triple
            self.exact[(vendor.lower(), product.lower())].append((triple, created))
            vendor_name, product_name = normalize(vendor, True), normalize(product)
            if vendor_name and product_name:
                group = self.groups.setdefault(vendor_name, {})
                group.setdefault(product_name, []).append((triple, created))

    def available_products(self, triples, day):
        """Return the requested triples already in the dictionary on day."""
        products = set()
        for triple in triples:
            if self.entries.get(triple, day + 1) <= day:
                products.add(triple)
        return products

    def candidates(self, vendor, product):
        """Return scored candidates within an equal normalized vendor group."""
        key = (normalize(vendor, True), normalize(product))
        if key not in self.candidate_cache:
            candidates = []
            if all(key):
                for name, entries in self.groups.get(key[0], {}).items():
                    if min(len(name), len(key[1])) / max(len(name), len(key[1])) < self.minimum_threshold:
                        continue
                    score = similarity(key[1], name)
                    if score + 1e-12 >= self.minimum_threshold:
                        for triple, created in entries:
                            candidates.append((score, triple, created))
            self.candidate_cache[key] = candidates
        return self.candidate_cache[key]

    def normalized_matches(self, vendor, product, day, threshold):
        if threshold < self.minimum_threshold or threshold > 1:
            raise ValueError('Threshold outside indexed range')
        best = -1.0
        products = set()
        for score, triple, created in self.candidates(vendor, product):
            if created > day or score + 1e-12 < threshold:
                continue
            if score > best + 1e-12:
                products.clear()
                best = score
            if abs(score - best) < 1e-12:
                products.add(triple)
        return products
