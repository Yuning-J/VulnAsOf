"""Replay the first twenty decision-chain inventories with fixed dictionary versions."""
from collections import Counter
import csv
import json
from pathlib import Path

from experiments.decision_chain import save_rows, summarize_runs
from experiments.decision_chain_inputs import (
    FIRST, INVENTORY_COUNT, LAST, RELEASE_PIN, SAMPLE_LAST, cohort_columns, inventory_index, load_matching_inputs,
    project_truth, verify_file,
)
from experiments.decision_chain_matching import first_inventory_alerts
from experiments.decision_chain_outcomes import FACTORIALS, YEARS, collect_contrasts
from experiments.decision_chain_replay import build_runs, fixed_arms, replay
from experiments.version_filter_inputs import dictionary_versions, inventory_truth, recover_matches
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.signals.reader import SignalReader

RESULTS = Path('results')
CHAIN = RESULTS / 'decision_chain'
STAGE2 = RESULTS / 'stage2'
DESTINATION = RESULTS / 'version_filter_check_v1'
SAMPLE_SIZE = 20
POLICIES = {'primary': 'Two-tier', 'CVSS-any': 'CVSS-any'}
OUTCOME_KEY = ('inventory', 'scenario', 'arm', 'publication_year')
CONTRAST_KEY = ('inventory', 'factorial', 'effect', 'publication_year')


def archived_inventories():
    """Take a prefix in the archived draw order, with no sorting or outcome selection."""
    pins = json.loads((CHAIN / 'terminal_matcher/inputs.json').read_text())['baseline_files']
    for filename in ('inventories.json', 'inputs.json', 'outcomes.csv', 'contrasts.csv'):
        verify_file(CHAIN / filename, pins[filename])
    sampled = json.loads((CHAIN / 'inventories.json').read_text())['sampled']
    if len(sampled) != INVENTORY_COUNT:
        raise ValueError('Unexpected primary sample size')
    inventories = {}
    for index, (name, products) in enumerate(sampled.items()):
        if index == SAMPLE_SIZE:
            break
        if name != f'sampled_{index:03d}' or len(set(map(tuple, products))) != 50 or len(products) != 50:
            raise ValueError(f'Unexpected primary draw: {name}')
        inventories[name] = products
    return inventories


def compare_archive(path, rows, keys):
    """Compare every field in every selected CSV row, including undefined values."""
    expected = {}
    for row in rows:
        key = tuple(row[field] for field in keys)
        if key in expected:
            raise ValueError(f'Duplicate replay row: {key}')
        expected[key] = {}
        for name, value in row.items():
            expected[key][name] = '' if value is None else str(value)
    checked = set()
    with path.open(newline='') as handle:
        for record in csv.DictReader(handle):
            key = tuple(record[field] for field in keys)
            if key not in expected:
                continue
            if key in checked or record != expected[key]:
                raise ValueError(f'{path.name} mismatch at {key}: archive {record}, replay {expected[key]}')
            checked.add(key)
    if missing := expected.keys() - checked:
        raise ValueError(f'Missing archive row in {path.name}: {min(missing)}')
    return len(checked)


def replay_truth(reader, inventories, truth, verifiable, alerts):
    """Reuse the original 15% factorials, schedules, rankers, evaluator and contrasts."""
    arms = []
    for arm in fixed_arms():
        if arm.scenario == 'primary' or (arm.scenario == 'ranking' and arm.policy == 'CVSS-any'):
            arms.append(arm)
    factorials = []
    for definition in FACTORIALS:
        if definition[0] in POLICIES:
            factorials.append(definition)
    runs = build_runs(inventories, truth, verifiable, None, alerts, reader, FIRST, LAST, arms)
    replay(reader, runs, FIRST, LAST, 3, 9.0)
    outcomes, named = summarize_runs(runs, reader)
    contrasts = collect_contrasts(outcomes, named, factorials)
    return outcomes, contrasts


def verify_baseline(outcomes, contrasts):
    cells = SAMPLE_SIZE * len(POLICIES) * 4 * (1 + len(YEARS))
    if len(outcomes) != cells or len(contrasts) != cells:
        raise ValueError('Incomplete unfiltered factorials')
    checks = {'outcome_rows': compare_archive(CHAIN / 'outcomes.csv', outcomes, OUTCOME_KEY),
              'contrast_rows': compare_archive(CHAIN / 'contrasts.csv', contrasts, CONTRAST_KEY)}
    print('Exact unfiltered archive agreement:', checks, flush=True)
    return checks


def measurements(variant, outcomes, contrasts):
    """Keep exact counts for both endpoints of the total overstatement contrast."""
    cells = {}
    for row in outcomes:
        if row['publication_year'] == 'all':
            cells[row['inventory'], row['arm']] = row
    rows = []
    for contrast in contrasts:
        if contrast['publication_year'] != 'all' or contrast['effect'] != 'total':
            continue
        inventory = contrast['inventory']
        policy = POLICIES[contrast['factorial']]
        dated = cells[inventory, f'either/{policy}/dated']
        snapshot = cells[inventory, f'snapshot/{policy}/snapshot']
        for field in ('truly_affected', 'tickets_offered', 'addressable'):
            if dated[field] != snapshot[field]:
                raise ValueError(f'Arm totals differ for {inventory}: {field}')
        rows.append({'variant': variant, 'inventory': inventory, 'policy': policy,
                     'queue': dated['truly_affected'], 'tickets': dated['tickets_offered'],
                     'addressable': dated['addressable'], 'dated_fixes': dated['preempted'],
                     'snapshot_fixes': snapshot['preempted'], 'overstatement': contrast['difference']})
    return rows


def run_check():
    inventories = archived_inventories()
    owners = inventory_index(inventories)
    reader = SignalReader(RESULTS / 'epss/release', RELEASE_PIN)
    records, dictionary, _, digests = load_matching_inputs(reader, STAGE2)
    archive = json.loads((CHAIN / 'inputs.json').read_text())
    if (reader.manifest['schema_version'] != 7 or reader.manifest['last_day'] != LAST
            or archive['release_manifest_sha256'] != reader.digest or archive['stage2'] != digests
            or max(dictionary.entries.values()) > LAST):
        raise ValueError('Primary input pins or replay horizon differ')
    cohort = cohort_columns(reader)
    primary, verifiable = project_truth(STAGE2 / 'final_truth.jsonl', cohort, owners)
    index = (RESULTS / 'stage1/products.sqlite').resolve()
    matches, counts = recover_matches(reader.directory, STAGE2, index, cohort, owners)
    unfiltered = inventory_truth(matches, owners)
    if unfiltered != primary:
        raise ValueError('Unfiltered inventory pairs differ from the primary truth')
    print('Verified versioned inputs:', counts, flush=True)
    alerts = first_inventory_alerts(records, cohort, dictionary, None, owners, LAST)
    outcomes, contrasts = replay_truth(reader, inventories, unfiltered, verifiable, alerts)
    checks = verify_baseline(outcomes, contrasts)
    rows = measurements('unfiltered', outcomes, contrasts)

    versions, digest = dictionary_versions(STAGE2, dictionary, owners)
    products = []
    for product, choice in sorted(versions.items()):
        part, vendor, name = product
        present = dictionary.entries.get(product, SAMPLE_LAST + 1) <= SAMPLE_LAST
        products.append({'part': part, 'vendor': vendor, 'product': name, 'inventories': len(owners[product]),
                         'in_2023_dictionary': present, 'case': choice.case,
                         'highest': choice.highest, 'lowest': choice.lowest})
    for variant in ('highest', 'lowest'):
        print('Replaying', variant, flush=True)
        fixed = {}
        for product, choice in versions.items():
            fixed[product] = getattr(choice, variant)
        filtered = inventory_truth(matches, owners, fixed)
        for name in inventories:
            if not filtered[name].keys() <= primary[name].keys():
                raise ValueError(f'New pairs after filtering: {name}')
        outcomes, contrasts = replay_truth(reader, inventories, filtered, verifiable, alerts)
        rows.extend(measurements(variant, outcomes, contrasts))

    save_rows(DESTINATION / 'products.csv', products)
    save_rows(DESTINATION / 'measurements.csv', rows)
    cases = Counter(fixed=0, no_version=0, unorderable=0)
    for product in products:
        cases[product['case']] += 1
    checks.update({'release_manifest_sha256': reader.digest, 'stage2': digests, 'dictionary_sha256': digest,
                   'match_checks': counts, 'cohort': len(cohort), 'matches': len(matches),
                   'product_cases': cases})
    for filename in ('inventories.json', 'outcomes.csv', 'contrasts.csv'):
        checks[filename] = sha256_file(CHAIN / filename)
    write_json(DESTINATION / 'checks.json', checks)
    print('Saved checks and measurements under', DESTINATION, flush=True)


def main():
    DESTINATION.mkdir(parents=True, exist_ok=True)
    try:
        run_check()
    except ValueError as error:
        (DESTINATION / 'REPORT.md').write_text(f'# Version-filtered replay stopped\n\n{error}\n')
        raise


if __name__ == '__main__':
    main()
