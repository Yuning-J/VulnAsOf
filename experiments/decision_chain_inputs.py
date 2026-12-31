"""Pinned release inputs and the pre-cohort inventory draw."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date
import json

import numpy as np

from experiments.check_products import point_groups
from experiments.matching_inputs import load_dictionary, read_records
from vulnasof.matching.records import value_on, vulnerable_products
from vulnasof.signals.files import sha256_file

RELEASE_PIN = 'b4411a2767ffaab18e75a27d0407a7d1d7bc80a9a5051b9c3a6b2690a4bb202b'
SAMPLE_FIRST = date(2021, 4, 14).toordinal()
SAMPLE_LAST = date(2023, 12, 31).toordinal()
FIRST = date(2024, 1, 1).toordinal()
PUBLICATION_LAST = date(2026, 8, 27).toordinal()
LAST = date(2026, 10, 26).toordinal()
SEED = 20261123
INVENTORY_COUNT = 200


@dataclass(frozen=True)
class InventoryDesign:
    name: str
    size: int = 50
    parts: tuple[str, ...] | None = ('a', 'o', 'h')
    vendor_concentration: bool = False
    uniform: bool = False


DESIGNS = (
    InventoryDesign('size_20', size=20),
    InventoryDesign('size_100', size=100),
    InventoryDesign('applications', parts=('a',)),
    InventoryDesign('os_hardware', parts=('o', 'h')),
    InventoryDesign('vendor_concentrated', vendor_concentration=True),
    InventoryDesign('uniform', uniform=True),
)


def verify_file(path, expected):
    """Fail before using a cache whose bytes differ from its provenance."""
    digest = sha256_file(path)
    if digest != expected:
        raise ValueError(f'Digest mismatch: {path}')
    return digest


def count_year_end_products(publications, configurations):
    """Return per-CVE triple and vendor counts plus pre-cohort configuration diagnostics."""
    in_window = (publications >= SAMPLE_FIRST) & (publications <= SAMPLE_LAST)
    product_counts = Counter()
    vendor_counts = Counter()
    known = 0
    contributors = 0
    for column, points in configurations:
        if not in_window[column]:
            continue
        products = vulnerable_products(value_on(points, SAMPLE_LAST))
        if products is None:
            continue
        known += 1
        contributors += bool(products)
        product_counts.update(products)
        vendor_counts.update(set(map(product_vendor, products)))
    publication_count = int(in_window.sum())
    diagnostics = {
        'publication_window_cves': publication_count,
        'unknown_configuration_cves': publication_count - known,
        'known_empty_configuration_cves': known - contributors,
        'contributing_cves': contributors,
        'universe_products': len(product_counts),
        'universe_vendors': len(vendor_counts),
    }
    return product_counts, vendor_counts, diagnostics


def sample_inventories(published, configurations):
    """Draw the fixed primary inventories and report pre-cohort sampling diagnostics."""
    product_counts, vendor_counts, diagnostics = count_year_end_products(published, configurations)
    return draw_primary_inventories(product_counts, vendor_counts, diagnostics)


def draw_primary_inventories(product_counts, vendor_counts, diagnostics):
    """Draw the primary family from the full population and count distinct sampled products."""
    design = InventoryDesign('primary', parts=None)
    inventories = draw_family(design, product_counts, vendor_counts, INVENTORY_COUNT, SEED)
    sampled_products = set()
    for inventory in inventories.values():
        sampled_products.update(inventory)
    return inventories, {
        **diagnostics,
        'sampled_distinct_products': len(sampled_products),
        'sampled_distinct_vendors': len(set(map(product_vendor, sampled_products))),
    }


def product_vendor(product):
    return product[1]


def probabilities(population, counts):
    """Return normalized CVE counts for the given order."""
    weights = np.fromiter(map(counts.__getitem__, population), dtype=np.float64)
    return weights / weights.sum()


def choose(population, size, generator, weights):
    """Draw ordered distinct population entries by their indexed probability."""
    positions = generator.choice(len(population), size, replace=False, p=weights)
    return list(map(population.__getitem__, positions))


def draw_family(design, product_counts, vendor_counts, number, seed):
    """Draw one family with its own fresh generator and lexically ordered populations."""
    generator = np.random.default_rng(seed)
    if design.vendor_concentration:
        return draw_vendor_family(product_counts, vendor_counts, number, generator)

    products = []
    for product in sorted(product_counts):
        if (design.parts is None or product[0] in design.parts) and product_counts[product] > 0:
            products.append(product)
    weights = None if design.uniform else probabilities(products, product_counts)
    inventories = {}
    for index in range(number):
        inventories[f'sampled_{index:03d}'] = choose(products, design.size, generator, weights)
    return inventories


def draw_vendor_family(product_counts, vendor_counts, number, generator):
    """Draw five vendors by CVE count and up to ten of each vendor's weighted triples."""
    by_vendor = defaultdict(list)
    for product in sorted(product_counts):
        by_vendor[product[1]].append(product)
    vendors = sorted(by_vendor)
    vendor_weights = probabilities(vendors, vendor_counts)
    product_weights = {}
    for vendor, products in by_vendor.items():
        product_weights[vendor] = probabilities(products, product_counts)
    inventories = {}
    for index in range(number):
        inventory = []
        for vendor in choose(vendors, 5, generator, vendor_weights):
            products = by_vendor[vendor]
            inventory.extend(choose(products, min(10, len(products)), generator, product_weights[vendor]))
        inventories[f'sampled_{index:03d}'] = inventory
    return inventories


def project_truth(path, columns, inventory_index):
    """Index true intersections and the existence of any terminal vulnerable triple."""
    inventory_truth = defaultdict(dict)
    verifiable = set()
    seen = set()
    with path.open() as handle:
        for line in handle:
            identifier, products = json.loads(line)
            if identifier not in columns:
                continue
            column = columns[identifier]
            seen.add(column)
            if products:
                verifiable.add(column)
            for product in products:
                for name in inventory_index.get(tuple(product), ()):
                    inventory_truth[name][column] = None
    if len(seen) != len(columns):
        raise ValueError('Terminal truth lacks cohort CVEs')
    return inventory_truth, verifiable


def inventory_index(inventories):
    """Map triples to every inventory that owns them."""
    owners = defaultdict(list)
    for name, products in inventories.items():
        for product in products:
            owners[tuple(product)].append(name)
    return owners


def cohort_columns(reader):
    """Return publication-cohort columns keyed by CVE identifier."""
    dates = reader.catalog['published']
    columns = {}
    for column in np.flatnonzero((dates >= FIRST) & (dates <= PUBLICATION_LAST)):
        columns[str(reader.catalog['identifiers'][column])] = int(column)
    return columns


def load_trusted(reader):
    """Require both NVD configurations and CVSS to pass applicable checks."""
    with np.load(reader.directory / 'cvss_trust.npz', allow_pickle=False) as trust:
        trusted = trust['trust_days'] == reader.manifest['first_day']
    with (reader.directory / 'product_trust.jsonl').open() as handle:
        for line in handle:
            column, trust_day, *_ = json.loads(line)
            trusted[column] &= trust_day == 0
    return trusted


def load_matching_inputs(reader, stage2):
    """Reuse the stage-2 projection only when schema-7 source bytes agree."""
    cache = json.loads((stage2 / 'cache_checksums.json').read_text())
    provenance = json.loads((stage2 / 'input_provenance.json').read_text())
    if cache['release_manifest_sha256'] != provenance['manifest_sha256']:
        raise ValueError('Stage-2 cache and source pin differ')
    for name in ('catalog.npz', 'configurations.jsonl', 'affected_products.jsonl', 'rejections.npy'):
        if provenance['verified_files'][name] != reader.manifest['files'][name]:
            raise ValueError(f'Stage-2 and schema-7 matching inputs differ: {name}')
    digests = {}
    for name in ('records.jsonl', 'dictionary.jsonl', 'final_truth.jsonl'):
        digests[name] = verify_file(stage2 / name, cache['files'][name])
    truth = json.loads((stage2 / 'truth_provenance.json').read_text())
    if truth['feeds'] != reader.manifest['snapshot']['feeds'] or truth['truth_file_sha256'] != digests['final_truth.jsonl']:
        raise ValueError('Terminal NVD truth does not refer to the pinned release snapshot')
    artifacts = json.loads((stage2 / 'artifacts.json').read_text())['outputs']
    digests['inventories.json'] = verify_file(stage2 / 'inventories.json', artifacts['inventories.json']['sha256'])
    named = {}
    for name, inventory in json.loads((stage2 / 'inventories.json').read_text())['inventories'].items():
        named[name] = inventory['products']
    return read_records(stage2 / 'records.jsonl'), load_dictionary(stage2 / 'dictionary.jsonl'), named, digests
