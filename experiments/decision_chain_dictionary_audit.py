"""Check how publication-day dictionary gaps intersect the fixed 2x2 inventories."""
import argparse
from collections import Counter, defaultdict
import csv
from datetime import date
import json
from pathlib import Path

from experiments.decision_chain_inputs import FIRST, LAST, PUBLICATION_LAST, SAMPLE_LAST, inventory_index, verify_file
from experiments.extraction.run_extraction import iter_jsonl
from experiments.matching_inputs import load_dictionary, load_final_truth, read_records
from vulnasof.matching.names import normalize
from vulnasof.matching.records import facts_on
from vulnasof.signals.files import sha256_file, write_csv, write_json

STAGE2 = Path('results/stage2')
CHAIN = Path('results/decision_chain')
MODEL = Path('results/stage3/model_run')


def read_json(path):
    return json.loads(path.read_text())


def dated(products, dictionary, day):
    return {product for product in products if dictionary.get(product, day + 1) <= day}


def add_reachability(counts, products, available, config, dictionary, listing):
    counts['cves'] += 1
    counts['product_cve_pairs'] += len(products)
    counts['unavailable_product_cve_pairs'] += len(products - available)
    counts['any_product_unavailable'] += bool(products - available)
    if available:
        return
    counts['no_product_in_day0_dictionary'] += 1
    counts['no_dictionary_but_day0_nvd_cpe'] += bool(products & config)
    if listing:
        counts['no_product_in_dictionary_before_listing'] += not dated(products, dictionary, listing - 1)


def evaluate(destination):
    chain_inputs = read_json(CHAIN / 'inputs.json')
    pins = {}
    for filename in ('records.jsonl', 'dictionary.jsonl', 'final_truth.jsonl'):
        path = STAGE2 / filename
        pins[str(path)] = verify_file(path, chain_inputs['stage2'][filename])
    dictionary = load_dictionary(STAGE2 / 'dictionary.jsonl').entries
    truth = load_final_truth(STAGE2 / 'final_truth.jsonl')
    inventories_path = CHAIN / 'inventories.json'
    pins[str(inventories_path)] = sha256_file(inventories_path)
    inventories = read_json(inventories_path)
    inventory_sets = {**inventories['sampled'], **inventories['named']}
    owners = inventory_index(inventory_sets)
    groups = {family: set(inventory_index(inventories[family])) for family in ('sampled', 'named')}
    groups['all_inventories'] = set(owners)
    anchor_counts = {}
    for group, products in {**groups, **inventory_sets}.items():
        products = set(map(tuple, products))
        anchor_counts[group] = {'products': len(products),
                                'in_dictionary_at_2023_year_end': len(dated(products, dictionary, SAMPLE_LAST)),
                                'in_dictionary_at_replay_end': len(dated(products, dictionary, LAST))}
    with (MODEL / 'retrieval_development_cases.csv').open() as handle:
        development = {row['cve']: row for row in csv.DictReader(handle)}
    totals = defaultdict(Counter)
    per_inventory = defaultdict(Counter)
    distinct_absent = defaultdict(set)
    dev_cna = Counter()
    cohort_size = 0
    for record in read_records(STAGE2 / 'records.jsonl', truth):
        is_cohort = FIRST <= record.published <= PUBLICATION_LAST
        cohort_size += is_cohort
        is_dev = record.identifier in development
        if not (is_cohort or is_dev) or not record.truth:
            continue
        products = record.truth
        available = dated(products, dictionary, record.published)
        facts = facts_on(record, record.published)
        config = facts.configurations or set()
        if is_dev:
            dev = development[record.identifier]
            assert not record.kev and date.fromordinal(record.published).year == 2023
            assert len(available) == int(dev['available_truth_products'])
            if not available:
                names = {(normalize(vendor, True), normalize(product)) for vendor, product in facts.affected or ()}
                exact_names = {(normalize(vendor, True), normalize(product)) for _, vendor, product in products}
                dev_cna['no_dictionary'] += 1
                dev_cna['no_dictionary_with_exact_normalized_cna_name_pair'] += bool(names & exact_names)
        is_kev = record.published < record.kev <= LAST
        cohorts = ['stage3_dev'] if is_dev else ['2x2_all']
        if is_cohort and is_kev:
            cohorts.append('2x2_addressable_kev')
        for cohort in cohorts:
            listing = record.kev if cohort == '2x2_addressable_kev' else None
            add_reachability(totals[(cohort, 'catalogue')], products, available, config, dictionary, listing)
            distinct_absent[cohort].update(products - available)
            for name, inventory in groups.items():
                exposure = products & inventory
                if exposure:
                    bucket = totals[(cohort, name)]
                    add_reachability(bucket, exposure, exposure & available, config, dictionary, listing)
                    bucket['cves_whose_all_truth_is_unavailable'] += not available
            products_by_inventory = defaultdict(set)
            for triple in products:
                for inventory in owners.get(triple, ()):
                    products_by_inventory[inventory].add(triple)
            for name, exposure in products_by_inventory.items():
                bucket = per_inventory[(cohort, name)]
                add_reachability(bucket, exposure, exposure & available, config, dictionary, listing)
                bucket['cves_whose_all_truth_is_unavailable'] += not available
    assert cohort_size == chain_inputs['counts']['cohort_cves']
    assert totals['2x2_all', 'catalogue']['cves'] == chain_inputs['counts']['verifiable_cves']
    assert totals['stage3_dev', 'catalogue']['cves'] == len(development)
    assert dev_cna['no_dictionary'] == totals['stage3_dev', 'catalogue']['no_product_in_day0_dictionary'] == 936
    compared = 0
    outcomes_path = CHAIN / 'outcomes.csv'
    pins[str(outcomes_path)] = sha256_file(outcomes_path)
    with outcomes_path.open() as handle:
        for row in csv.DictReader(handle):
            if row['scenario'] == 'primary' and row['arm'] == 'either/Two-tier/dated' and row['publication_year'] == 'all':
                assert per_inventory['2x2_all', row['inventory']]['cves'] == int(row['truly_affected']), row['inventory']
                assert per_inventory['2x2_addressable_kev', row['inventory']]['cves'] == int(row['addressable']), row['inventory']
                compared += 1
    assert compared == len(inventory_sets) == 203
    distinct = {}
    for cohort, absent in distinct_absent.items():
        distinct[cohort] = {'distinct_absent_triples': len(absent)}
        for group, inventory in groups.items():
            distinct[cohort][group] = len(absent & inventory)
    write_json(destination / 'summary.json', {'method': 'Exact terminal-NVD product triples; inventory counts deduplicate a CVE within each union.',
        'source_hashes': pins, 'inventories_reconciled_against_2x2': compared,
        'inventory_anchor': anchor_counts, 'distinct_unavailable_products': distinct, 'development_cna': dev_cna,
        'union_counts': {f'{cohort}/{group}': counts for (cohort, group), counts in sorted(totals.items())}})
    fields = ('cves', 'product_cve_pairs', 'unavailable_product_cve_pairs', 'any_product_unavailable',
              'no_product_in_day0_dictionary', 'no_dictionary_but_day0_nvd_cpe',
              'no_product_in_dictionary_before_listing', 'cves_whose_all_truth_is_unavailable')
    write_csv(destination / 'inventories.csv', ['cohort', 'inventory', *fields],
              ([*key, *(per_inventory[key][field] for field in fields)] for key in sorted(per_inventory)))
    return development


def retry_development(development, destination):
    gate_counts = Counter()
    for case in iter_jsonl(MODEL / 'per_cve_audit.jsonl.gz'):
        if case['cve'] not in development:
            continue
        row = development[case['cve']]
        initial = case['predictions']['llm-select']
        gate_counts['development'] += 1
        assert bool(case['true_candidate_positions']) == bool(int(row['true_top_20']))
        if case['reply_status'] != 'valid' or initial:
            continue
        gate_counts['valid_none'] += 1
        gate_counts['valid_none_top20_hit'] += int(row['true_top_20']) > 0
        gate_counts['valid_none_top50_hit'] += int(row['true_top_50']) > 0
        gate_counts['valid_none_newly_reachable_at_50'] += int(row['true_top_50']) > 0 and int(row['true_top_20']) == 0
    assert gate_counts['development'] == len(development)
    write_json(destination / 'retry_development_ceiling.json', dict(gate_counts))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, required=True)
    arguments = parser.parse_args()
    arguments.destination.mkdir(parents=True, exist_ok=True)
    retry_development(evaluate(arguments.destination), arguments.destination)


if __name__ == '__main__':
    main()
