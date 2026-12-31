"""Inventory sensitivity designs and pre-cohort product weights."""
from collections import Counter
import unittest

import numpy as np

from experiments.decision_chain_inputs import InventoryDesign, SAMPLE_LAST, SEED, count_year_end_products, draw_family


def product_counts_fixture():
    """Give each part enough triples to draw 50 and include one short vendor."""
    counts = Counter()
    for part in ('a', 'h', 'o'):
        for vendor_index in range(8):
            for product_index in range(8):
                counts[part, f'vendor_{vendor_index}', f'product_{product_index}'] = product_index + 1
    counts['a', 'short_vendor', 'widget'] = 10
    return counts


def configuration(*products):
    """Represent vulnerable product triples as one configuration node."""
    matches = []
    for product in products:
        matches.append({'product': product, 'vulnerable': True})
    return [{'matches': matches, 'children': []}]


class InventorySamplerTests(unittest.TestCase):
    def test_size_designs_draw_the_requested_number_of_distinct_triples(self):
        products = product_counts_fixture()
        for size in (20, 100):
            with self.subTest(size=size):
                design = InventoryDesign('fixture_size', size=size)

                inventories = draw_family(design, products, Counter(), 4, SEED)

                for inventory in inventories.values():
                    self.assertEqual(len(inventory), size)
                    self.assertEqual(len(set(inventory)), size)

    def test_part_designs_draw_only_the_requested_parts(self):
        products = product_counts_fixture()
        for parts in (('a',), ('o', 'h')):
            with self.subTest(parts=parts):
                design = InventoryDesign('fixture_parts', parts=parts)

                inventories = draw_family(design, products, Counter(), 4, SEED)

                for inventory in inventories.values():
                    self.assertEqual(len(inventory), 50)
                    self.assertTrue(all(product[0] in parts for product in inventory))

    def test_vendor_concentration_draws_five_vendors_and_keeps_short_vendor(self):
        products = product_counts_fixture()
        vendor_counts = Counter()
        for _, vendor, _ in products:
            vendor_counts[vendor] += 1
        vendor_counts['short_vendor'] = 100_000
        design = InventoryDesign('fixture_vendors', vendor_concentration=True)

        inventories = draw_family(design, products, vendor_counts, 4, SEED)

        for inventory in inventories.values():
            counts = Counter(map(lambda product: product[1], inventory))
            self.assertEqual(sorted(counts.values()), [1, 10, 10, 10, 10])
            self.assertEqual(counts['short_vendor'], 1)
            self.assertEqual(len(set(inventory)), 41)

    def test_uniform_design_draws_with_equal_probabilities_among_positive_counts(self):
        products = Counter({('a', 'vendor', 'heavy'): 10_000, ('a', 'vendor', 'light'): 1,
                            ('a', 'vendor', 'medium'): 10, ('a', 'vendor', 'zero'): 0})
        design = InventoryDesign('fixture_uniform', size=2, uniform=True)

        inventories = draw_family(design, products, Counter(), 10, SEED)

        without_skew = Counter({('a', 'vendor', 'heavy'): 1, ('a', 'vendor', 'light'): 1,
                               ('a', 'vendor', 'medium'): 1})
        self.assertEqual(inventories, draw_family(design, without_skew, Counter(), 10, SEED))
        self.assertTrue(any(('a', 'vendor', 'heavy') not in inventory for inventory in inventories.values()))
        self.assertTrue(all(('a', 'vendor', 'zero') not in inventory for inventory in inventories.values()))

    def test_year_end_vendor_weight_counts_each_cve_once_across_its_triples(self):
        first = ('a', 'vendor', 'first')
        second = ('h', 'vendor', 'second')
        later = ('o', 'other_vendor', 'later')
        publications = np.array([SAMPLE_LAST - 15, SAMPLE_LAST, SAMPLE_LAST + 1])
        configurations = [
            (0, [(SAMPLE_LAST, configuration(first, second)), (SAMPLE_LAST + 1, configuration(later))]),
            (1, [(SAMPLE_LAST, configuration(second))]),
            (2, [(SAMPLE_LAST + 1, configuration(later))]),
        ]

        products, vendors, _ = count_year_end_products(publications, configurations)

        self.assertEqual(products, Counter({first: 1, second: 2}))
        self.assertEqual(vendors, Counter({'vendor': 2}))
