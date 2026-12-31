"""Rerun the Stage-2b core policy under the three fixed truth variants."""
import csv
import json
from collections import defaultdict
from pathlib import Path

from experiments.check_products import point_groups
from experiments.decision_chain import save_rows
from experiments.decision_chain_inputs import (
    FIRST, LAST, RELEASE_PIN, cohort_columns, inventory_index, load_matching_inputs, sample_inventories,
)
from experiments.decision_chain_matching import first_inventory_alerts
from experiments.decision_chain_outcomes import FACTORIALS, collect_contrasts, sample_distributions, summarize_run
from experiments.decision_chain_replay import build_runs, fixed_arms, replay
from experiments.matching_inputs import load_final_truth
from experiments.matching_truth import DESTINATION, STAGE2, VARIANTS
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.signals.reader import SignalReader

DECISION_CHAIN = Path('results/decision_chain')
RELEASE = Path('results/epss/release')


def independent_sets(path):
    merged = {}
    with path.open() as handle:
        for line in handle:
            cve, _, microsoft, packages = json.loads(line)
            merged[cve] = frozenset(map(tuple, microsoft + packages))
    return merged


def project_reference(cohort, reference, owners, inventories, *, included=None):
    """Project a product reference onto each inventory and mark verifiable CVEs."""
    intersections = {}
    for inventory in inventories:
        intersections[inventory] = {}
    verifiable = set()
    for cve, column in cohort.items():
        triples = reference[cve]
        if included is not None and cve not in included:
            continue
        if triples:
            verifiable.add(column)
        for triple in triples:
            for inventory in owners.get(triple, ()):
                intersections[inventory][column] = None
    return intersections, verifiable


def project_variant(cohort, nvd, independent, agrees, owners, inventories, variant):
    reference = nvd
    if variant == 'T-union':
        reference = {}
        for cve in cohort:
            reference[cve] = nvd[cve] | independent.get(cve, frozenset())
    included = agrees if variant == 'T-nvd-agree' else None
    return project_reference(cohort, reference, owners, inventories, included=included)


def restrict_alerts(alerts, included):
    restricted = {}
    for matcher, inventories in alerts.items():
        restricted[matcher] = defaultdict(dict)
        for inventory, entries in inventories.items():
            for column, day in entries.items():
                if column in included:
                    restricted[matcher][inventory][column] = day
    return restricted


def factorial_design(factorial):
    """Return the (name, matcher, policy, scenario) entry of a named 2x2 factorial."""
    for entry in FACTORIALS:
        if entry[0] == factorial:
            return entry
    raise ValueError(f'Unknown factorial: {factorial}')


def build_factorial_runs(inventories, intersections, verifiable, alerts, reader, factorial, *, last=LAST):
    """Build a factorial's four arms with the same reference-based allowance per inventory."""
    _, matcher_base, policy, scenario = factorial_design(factorial)
    arms = []
    for arm in fixed_arms():
        if arm.scenario == scenario and arm.policy == policy and arm.matcher in (matcher_base, 'snapshot'):
            arms.append(arm)
    return build_runs(inventories, intersections, verifiable, None, alerts, reader, FIRST, last, tuple(arms))


def replay_primary(reader, runs, *, last=LAST):
    replay(reader, runs, FIRST, last, age_days=3, severity=9.0)


def save_variant(destination, reader, runs, *, last=LAST, factorial='primary'):
    outcomes, named = [], defaultdict(dict)
    for run in runs:
        rows, intervals = summarize_run(run, reader.catalog['published'], reader.listings, last)
        outcomes.extend(rows)
        if intervals is not None:
            named[run.inventory][run.arm.name] = intervals
    factorials = tuple(entry for entry in FACTORIALS if entry[0] == factorial)
    contrasts = collect_contrasts(outcomes, named, factorials)
    save_rows(destination / 'outcomes.csv', outcomes)
    save_rows(destination / 'contrasts.csv', contrasts)
    coverage = sample_distributions(outcomes, ('scenario', 'arm', 'publication_year'), ('coverage',))
    effects = sample_distributions(contrasts, ('factorial', 'effect', 'publication_year'), ('difference',))
    save_rows(destination / 'sampled_outcomes.csv', coverage)
    save_rows(destination / 'sampled_contrasts.csv', effects)
    return effects


def verify_baseline(destination, previous, *, factorial='primary'):
    _, matcher_base, policy, scenario = factorial_design(factorial)
    allowed_arms = set()
    for matcher in (matcher_base, 'snapshot'):
        for clock in ('dated', 'snapshot'):
            allowed_arms.add(f'{matcher}/{policy}/{clock}')
    checks = {}
    for filename in ('outcomes.csv', 'contrasts.csv', 'sampled_outcomes.csv', 'sampled_contrasts.csv'):
        with (destination / filename).open(newline='') as handle:
            actual = list(csv.DictReader(handle))
        with (previous / filename).open(newline='') as handle:
            expected = []
            for row in csv.DictReader(handle):
                if 'factorial' in row:
                    if row['factorial'] == factorial and row.get('metric', 'difference') == 'difference':
                        expected.append(row)
                elif (row['scenario'] == scenario and row['arm'] in allowed_arms
                      and row.get('metric', 'coverage') == 'coverage'):
                    expected.append(row)
        if actual != expected:
            raise ValueError(f'Baseline differs from the decision chain in {filename}')
        checks[filename] = len(actual)
    return checks


def load_replay_inputs(release, stage2, decision_chain, release_pin):
    """Load the pinned release and verify the fixed inventory draw against the decision chain."""
    reader = SignalReader(release, release_pin)
    records, dictionary, named, digests = load_matching_inputs(reader, stage2)
    saved = json.loads((decision_chain / 'inventories.json').read_text())
    sampled, sampling = sample_inventories(reader.catalog['published'], point_groups(release / 'configurations.jsonl'))
    rebuilt = {'sampled': sampled, 'named': named, 'sampling': sampling}
    if json.loads(json.dumps(rebuilt)) != saved:
        raise ValueError('Rebuilt inventories differ from the decision chain')
    return reader, {**sampled, **named}, records, dictionary, digests


def main(variants=VARIANTS):
    reader, inventories, records, dictionary, digests = load_replay_inputs(RELEASE, STAGE2, DECISION_CHAIN, RELEASE_PIN)
    cohort = cohort_columns(reader)
    owners = inventory_index(inventories)
    print('Verified release, matching inputs and all 203 fixed inventories', flush=True)

    agrees = set(json.loads((DESTINATION / 'exact_agreement_cves.json').read_text()))
    alert_cohort = cohort
    if variants == ('T-nvd-agree',):
        alert_cohort = {}
        for cve, column in cohort.items():
            if cve in agrees:
                alert_cohort[cve] = column
    alerts = first_inventory_alerts(records, alert_cohort, dictionary, None, owners, LAST)
    print('Computed fixed dated alerts for the core replay', flush=True)
    nvd = load_final_truth(STAGE2 / 'final_truth.jsonl')
    independent = independent_sets(DESTINATION / 'independent_truth.jsonl')
    runs_by_variant, all_runs, cohorts = {}, [], {}
    for variant in VARIANTS:
        intersections, verifiable = project_variant(cohort, nvd, independent, agrees, owners, inventories, variant)
        cohorts[variant] = {'publication_cohort': len(verifiable) if variant == 'T-nvd-agree' else len(cohort),
                            'verifiable': len(verifiable)}
        if variant not in variants:
            continue
        variant_alerts = restrict_alerts(alerts, verifiable) if variant == 'T-nvd-agree' else alerts
        runs = build_factorial_runs(inventories, intersections, verifiable, variant_alerts, reader, 'primary')
        runs_by_variant[variant] = runs
        all_runs.extend(runs)
    replay_primary(reader, all_runs)
    for variant, runs in runs_by_variant.items():
        destination = DESTINATION / variant
        destination.mkdir(exist_ok=True)
        save_variant(destination, reader, runs)
        print(f'Saved core schedules for {variant}', flush=True)
    checks = verify_baseline(DESTINATION / 'T-nvd', DECISION_CHAIN)
    write_json(DESTINATION / 'replay_check.json', {
        'release_manifest_sha256': reader.digest, 'stage2_input_sha256': digests,
        'fixed_inventory_file_sha256': sha256_file(DECISION_CHAIN / 'inventories.json'),
        'inventories_reproduced': len(inventories), 'cohorts': cohorts, 'baseline_csv_rows_exact': checks,
    })


if __name__ == '__main__':
    main()
