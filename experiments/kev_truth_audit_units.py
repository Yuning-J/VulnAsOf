"""Product-level attribution of primary replay admissions and audit units."""
from collections import defaultdict
from dataclasses import dataclass

import numpy as np

TRIPLE_FIELDS = ('part', 'vendor', 'product')
UNIT_FIELDS = ('unit_id', 'cve', *TRIPLE_FIELDS)
KEY_FIELDS = (*UNIT_FIELDS, 'in_nvd_truth', 'admitted_either', 'admitted_terminal',
              'inventory_count', 'tier')
ANNOTATOR_FIELDS = ('affected', 'evidence_url', 'affected_versions', 'notes')
SHEET_FIELDS = (*UNIT_FIELDS, 'cpe_title', 'description', 'reference_urls',
                'cna_adp_affected_entries', *ANNOTATOR_FIELDS)
UNIT_LIMIT = 800
SAMPLE_SEED = 20261126

Triple = tuple[str, str, str]


@dataclass(frozen=True)
class AuditUnit:
    cve: str
    triple: Triple
    in_nvd_truth: bool
    admitted_either: bool
    admitted_terminal: bool
    inventory_count: int
    tier: int


def admission_witnesses(product_days, owners, inventory_days):
    """Return the inventory owners for each (column, triple) on its queue-entry day.

    Matching against single-product inventories recovers the first match for
    each triple. The minimum of those days must equal the actual inventory
    entry day. All triples tying on that day witness the admission together.
    """
    witnesses = defaultdict(set)
    reconstructed = defaultdict(dict)
    for triple, days in product_days.items():
        for inventory in owners[triple]:
            actual = inventory_days[inventory]
            for column, day in days.items():
                first_days = reconstructed[inventory]
                first_days[column] = min(day, first_days.get(column, day))
                if actual.get(column) == day:
                    witnesses[column, triple].add(inventory)
    for inventory, days in inventory_days.items():
        if reconstructed[inventory] != days:
            raise ValueError(f'Product matches do not reproduce entries for {inventory}')
    return witnesses


def build_units(cohort, truth, either, terminal, owners, sampled_names, varying, addressable):
    """Build one unit per owned final truth or admission triple, in CVE/triple order.

    Truth maps CVE identifiers to triples. Admissions map (column, triple) to
    the inventories that entered on that triple. Only the given KEV cohort is used.
    """
    admissions = defaultdict(set)
    for column, triple in either.keys() | terminal.keys():
        admissions[column].add(triple)

    units = []
    for cve, column in sorted(cohort.items()):
        truth_triples = truth[cve]
        for triple in sorted(truth_triples | admissions[column]):
            if triple not in owners:
                continue
            key = (column, triple)
            in_truth = triple in truth_triples
            inventories = set(owners[triple]) if in_truth else either.get(key, set()) | terminal.get(key, set())
            tier = 3
            if not sampled_names.isdisjoint(inventories):
                if cve in varying:
                    tier = 1
                elif cve in addressable:
                    tier = 2
            units.append(AuditUnit(cve, triple, in_truth, key in either, key in terminal,
                                   len(inventories), tier))
    return units


def select_units(units):
    """Keep up to 800 units, sampling only sorted tier 3 when needed."""
    ordered = sorted(units, key=unit_identity)
    if len(ordered) <= UNIT_LIMIT:
        return ordered
    priority = []
    tier_three = []
    for unit in ordered:
        if unit.tier == 3:
            tier_three.append(unit)
        else:
            priority.append(unit)
    remaining = UNIT_LIMIT - len(priority)
    if remaining < 0:
        raise ValueError('Tiers 1 and 2 exceed the 800-unit limit')
    positions = np.random.default_rng(SAMPLE_SEED).choice(len(tier_three), remaining, replace=False)
    priority.extend(map(tier_three.__getitem__, positions))
    return sorted(priority, key=unit_identity)


def unit_identity(unit):
    return unit.cve, unit.triple
