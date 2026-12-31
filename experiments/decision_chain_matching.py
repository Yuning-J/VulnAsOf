"""First inventory alerts from the fixed Stage-2 and Stage-3 matchers."""
from collections import defaultdict
from datetime import date
import json

from experiments.decision_chain_aliases import UnanimousAliases
from experiments.decision_chain_inputs import verify_file
from experiments.stage3_inputs import read_alias_observations
from vulnasof.matching.cna_normalised import CnaNormalised
from vulnasof.matching.either import Either
from vulnasof.matching.measures import candidate_days
from vulnasof.matching.names import normalize
from vulnasof.matching.nvd_cpe import NvdCpe
from vulnasof.matching.records import facts_on, value_on
from vulnasof.matching.recovery import RecoveryMatcher
from vulnasof.matching.recovery_rules import product_key, usable_names
from vulnasof.matching.recovery_types import RecoveryFacts
from vulnasof.matching.types import Facts

STAGE2_THRESHOLD = 0.85


def next_month(day):
    calendar = date.fromordinal(day)
    return date(calendar.year + (calendar.month == 12), calendar.month % 12 + 1, 1).toordinal()


def load_recovery(stage3, dictionary):
    """Read the archived monthly alias inputs and frozen recovery settings."""
    artifacts = json.loads((stage3 / 'artifacts.json').read_text())
    digests = {}
    for name in ('frozen_settings.json', 'alias_observations.jsonl'):
        digests[name] = verify_file(stage3 / name, artifacts[name]['sha256'])
    settings = json.loads((stage3 / 'frozen_settings.json').read_text())
    observations = list(read_alias_observations(stage3 / 'alias_observations.jsonl'))
    aliases = UnanimousAliases(observations, settings['minimum_support'], settings['confidence'])
    return RecoveryMatcher(dictionary, aliases, settings['recovery_threshold']), digests


def alias_transitions(observations):
    """Index observation months and all targets which could enter consensus."""
    months = defaultdict(set)
    products = defaultdict(set)
    for observation in observations:
        months[observation.key].add(next_month(observation.day))
        products[observation.key].update(observation.products)
    return months, products


def recovery_name_days(recovery, names, months, alias_products, inventory_owners):
    """Return possible decision changes, or None if no owned product can match."""
    vendor, product = names
    key = normalize(vendor, True), normalize(product)
    possible = set(alias_products.get(key, ()))
    cleaned = product_key(vendor, product, recovery.prefix, recovery.qualifiers)
    for score, transformed, _ in recovery.transformed.candidates(vendor, cleaned):
        if score + 1e-12 >= recovery.threshold:
            possible.update(recovery.originals[transformed])
    for part, vendor, product in tuple(possible):
        if part == 'h':
            firmware_key = (vendor, product_key(vendor, product))
            possible.update(recovery.firmware_models.get(firmware_key, ()))
    if not any(triple in inventory_owners for triple in possible):
        return None
    days = set(months.get(key, ()))
    for triple in possible:
        if triple in recovery.dictionary.entries:
            days.add(recovery.dictionary.entries[triple])
    return sorted(days)


def recovery_days(record, recovery, months, alias_products, name_days, inventory_owners, cutoff):
    """Enumerate visible name, creation, alias consensus and resumption changes."""
    days = set()
    for position, (start, names) in enumerate(record.affected):
        start = max(start, record.published)
        end = cutoff + 1
        if position + 1 < len(record.affected):
            end = min(end, record.affected[position + 1][0])
        if record.rejected:
            end = min(end, record.rejected)
        if start >= end:
            continue
        for pair in usable_names(names):
            if pair not in name_days:
                name_days[pair] = recovery_name_days(recovery, pair, months, alias_products, inventory_owners)
            transitions = name_days[pair]
            if transitions is None:
                continue
            days.add(start)
            for day in transitions:
                if start < day < end:
                    days.add(day)
            for _, resumed in record.pauses:
                if start < resumed < end:
                    days.add(resumed)
    return days


def record_alerts(alerts, products, column, day, inventory_owners):
    """Preserve each inventory's earliest alert day for a product set."""
    for triple in products:
        for name in inventory_owners.get(triple, ()):
            days = alerts[name]
            days[column] = min(day, days.get(column, day))


def first_inventory_alerts(records, cohort, dictionary, recovery, inventory_owners, cutoff):
    """Evaluate exact matcher change days and retain the first alert per inventory.

    Recovery queries are chronological so the archived monthly alias state is
    advanced once, including alias withdrawals and late dictionary creations.
    """
    nvd = NvdCpe()
    either = Either(nvd, CnaNormalised(dictionary, STAGE2_THRESHOLD))
    nvd_alerts = defaultdict(dict)
    either_alerts = defaultdict(dict)
    queries = defaultdict(list)
    name_days = {}
    if recovery is not None:
        months, alias_products = alias_transitions(recovery.aliases.observations)
    for record in records:
        if record.identifier not in cohort:
            continue
        for day in candidate_days(record, dictionary, cutoff):
            facts = facts_on(record, day)
            record_alerts(nvd_alerts, nvd.match(facts, day).products, record.column, day, inventory_owners)
            record_alerts(either_alerts, either.match(facts, day).products, record.column, day, inventory_owners)
        if recovery is not None:
            for day in recovery_days(record, recovery, months, alias_products, name_days, inventory_owners, cutoff):
                queries[day].append(record)
    if recovery is None:
        return {'either': either_alerts, 'nvd-cpe': nvd_alerts}
    print('Computed Stage-2 alerts and scheduled Stage-3 transitions', flush=True)

    recovery_alerts = defaultdict(dict)
    for name, days in either_alerts.items():
        recovery_alerts[name].update(days)
    for day, records_today in sorted(queries.items()):
        for record in records_today:
            facts = facts_on(record, day)
            recovery_facts = RecoveryFacts(facts.configurations, facts.affected, identifier=record.identifier)
            matches = recovery.match(recovery_facts, day)
            record_alerts(recovery_alerts, matches.products, record.column, day, inventory_owners)
    return {'either': either_alerts, 'nvd-cpe': nvd_alerts, 'either+recovery': recovery_alerts}


def terminal_inventory_matches(records, cohort, bound_affected, dictionary, inventory_owners, cutoff):
    """Project the cutoff NVD and commit-bound CNA/ADP fields before replay status gating."""
    nvd = NvdCpe()
    either = Either(nvd, CnaNormalised(dictionary, STAGE2_THRESHOLD))
    nvd_matches = defaultdict(dict)
    either_matches = defaultdict(dict)
    projected_columns = set()
    for record in records:
        if record.identifier not in cohort:
            continue
        if cohort[record.identifier] != record.column or record.column in projected_columns:
            raise ValueError(f'Unexpected Stage-2 cohort record: {record.identifier}')
        projected_columns.add(record.column)
        facts = Facts(value_on(record.configurations, cutoff), bound_affected.get(record.identifier))
        record_alerts(nvd_matches, nvd.match(facts, cutoff).products, record.column, record.published, inventory_owners)
        record_alerts(either_matches, either.match(facts, cutoff).products, record.column, record.published, inventory_owners)
    if len(projected_columns) != len(cohort):
        raise ValueError('Stage-2 records lack cohort CVEs')
    return nvd_matches, either_matches


def snapshot_alerts(affected_columns, publication_days):
    """Queue each truly affected CVE from its publication day."""
    alerts = {}
    for column in affected_columns:
        alerts[column] = int(publication_days[column])
    return alerts
