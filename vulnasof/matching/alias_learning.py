"""Walk-forward co-occurrence observations from dated CNA names and NVD CPEs."""
from collections import defaultdict
from functools import lru_cache

from vulnasof.matching.names import normalize, similarity
from vulnasof.matching.records import facts_on
from vulnasof.matching.recovery_rules import product_key, usable_names
from vulnasof.matching.recovery_types import AliasObservation


def learn_observations(records):
    """Align singleton pairs, or vendor/product-similar pairs in multi-product CVEs.

    Observations are made only when both sources are visible. Each later state
    replaces that CVE's vote, including a withdrawal when a pair disappears.
    Final evaluation truth is deliberately never read here.
    """
    observations = []
    for position, record in enumerate(records):
        days = {record.published}
        for points in (record.configurations, record.affected):
            for day, value in points:
                days.add(day)
        if record.rejected:
            days.add(record.rejected)
        for retired, resumed in record.pauses:
            days.update((retired, resumed))
        previous = {}
        for day in sorted(days):
            if day < record.published:
                continue
            facts = facts_on(record, day)
            current = align_names(facts)
            for key in previous.keys() | current.keys():
                products = current.get(key, frozenset())
                if products != previous.get(key, frozenset()):
                    observations.append(AliasObservation(day, record.identifier, record.published, key, products))
            previous = current
        if position % 50000 == 0:
            print('Alias histories', position, flush=True)
    observations.sort(key=observation_order)
    return observations


def align_names(facts):
    names = usable_names(facts.affected)
    current = {}
    if not names or not facts.configurations:
        return current
    vendor_groups = defaultdict(list)
    product_groups = defaultdict(set)
    for triple in facts.configurations:
        target = product_key(triple[1], triple[2])
        vendor_groups[normalize(triple[1], True)].append((target, triple))
        product_groups[target].add(triple)
    for vendor, product in names:
        key = normalize(vendor, True), normalize(product)
        source = product_key(vendor, product)
        aligned = set(product_groups.get(source, ()))
        if len(names) == 1 and len(facts.configurations) == 1:
            aligned.update(facts.configurations)
        for target, triple in vendor_groups.get(key[0], ()):
            if close_names(source, target):
                aligned.add(triple)
        if aligned:
            current[key] = frozenset(aligned)
    return current


@lru_cache(maxsize=200000)
def close_names(source, target):
    length = max(len(source), len(target))
    if length and min(len(source), len(target)) / length < 0.85:
        return False
    return similarity(source, target) >= 0.85


def observation_order(observation):
    return observation.day, observation.identifier, observation.key
