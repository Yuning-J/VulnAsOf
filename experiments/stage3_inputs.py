"""Offline sampling and dated text joins for the recovery experiment."""
from collections import defaultdict
from datetime import date
import hashlib
import json
import random

from vulnasof.matching.records import facts_on, value_on
from vulnasof.matching.recovery_types import AliasObservation, RecoveryFacts

SEED = 20261122
FIRST = date(2023, 1, 1).toordinal()
CUTOFF = date(2026, 10, 26).toordinal()
POST_RELEASE = date(2026, 8, 14).toordinal()


def stratified_sample(records, count, seed):
    """Equal allocation by publication year, seeded sampling within each year."""
    strata = defaultdict(list)
    for record in records:
        strata[date.fromordinal(record.published).year].append(record)
    generator = random.Random(seed)
    sample = []
    years = sorted(strata)
    for position, year in enumerate(years):
        quota = count // len(years) + (position < count % len(years))
        sample.extend(generator.sample(sorted(strata[year], key=record_identifier), min(quota, len(strata[year]))))
    return sample


def record_identifier(record):
    return record.identifier


def development_rank(record):
    return hashlib.sha256(('stage3-development:' + record.identifier).encode()).hexdigest()


def select_cohorts(records):
    development_pool = []
    heldout_pool = []
    other_pool = []
    kev = []
    after_release = []
    for record in records:
        if record.published < FIRST:
            if record.truth:
                development_pool.append(record)
            continue
        if record.published > CUTOFF:
            continue
        if record.truth:
            heldout_pool.append(record)
        if record.kev:
            kev.append(record)
        else:
            other_pool.append(record)
        if record.published >= POST_RELEASE:
            after_release.append(record)
    development = sorted(development_pool, key=development_rank)[:2000]
    evaluation = stratified_sample(heldout_pool, 20000, SEED)
    kit_others = stratified_sample(other_pool, 10000, SEED + 1)
    kit = {}
    for record in kev + kit_others + after_release:
        kit[record.identifier] = record
    return development, evaluation, kev, sorted(kit.values(), key=record_identifier), {
        'seed': SEED, 'kit_other_seed': SEED + 1, 'sampling': 'Equal publication-year allocation, random.Random.sample on identifier-sorted strata',
        'development_pool': len(development_pool), 'development': len(development),
        'all_truth_pool': len(heldout_pool), 'all_sample': len(evaluation), 'kev_catalogue': len(kev),
        'kit_other_sample': len(kit_others), 'post_model_release': len(after_release), 'kit_union': len(kit)}


def load_descriptions(path, selected_columns):
    histories = defaultdict(list)
    with path.open() as handle:
        for line in handle:
            column, day, text = json.loads(line)
            if column in selected_columns:
                histories[column].append((day, text))
    return histories


def read_alias_observations(path):
    """Yield dated alias observations from the Stage-3 JSONL export."""
    with path.open() as handle:
        for line in handle:
            day, identifier, published, key, products = json.loads(line)
            yield AliasObservation(day, identifier, published, tuple(key), frozenset(map(tuple, products)))


def recovery_facts(record, day, descriptions):
    facts = facts_on(record, day)
    description = value_on(descriptions.get(record.column, ()), day)
    if day < record.published or (record.rejected and day >= record.rejected):
        description = ''
    for retired, resumed in record.pauses:
        if retired <= day < resumed:
            description = ''
    return RecoveryFacts(facts.configurations, facts.affected, description, record.identifier)
