"""Verify the archived 2×2 cells and reconstruct named bootstrap indicators."""
from collections import defaultdict
import csv
import json

import numpy as np

from experiments.decision_chain import OUTCOME_METRICS
from experiments.decision_chain_inputs import LAST
from experiments.decision_chain_outcomes import FACTORIALS, bootstrap, collect_contrasts, sample_distributions
from experiments.independent_decision_chain_check import ARMS, check
from vulnasof.evaluation.outcomes import per_cve_outcomes
from vulnasof.signals.files import sha256_file


def read_core_outcomes(path, inventories, truth, published, listings):
    """Join the saved outcomes to the fixed cohort and terminal-NVD denominator."""
    expected = set()
    addressable = {}
    for inventory in inventories:
        for arm in ARMS:
            expected.add((inventory, arm))
        addressable[inventory] = sum(1 for column in truth[inventory] if published[column] < listings[column] <= LAST)
    numeric = set(OUTCOME_METRICS) | {'coverage_lower_95', 'coverage_upper_95'}
    rows = []
    with path.open(newline='') as handle:
        for row in csv.DictReader(handle):
            if row['scenario'] != 'primary' or row['publication_year'] != 'all':
                continue
            inventory, arm = row['inventory'], row['arm']
            expected.remove((inventory, arm))
            for measure in numeric:
                row[measure] = float(row[measure]) if row[measure] else None
            for measure in ('truly_affected', 'addressable', 'preempted', 'tickets_offered'):
                row[measure] = int(row[measure])
            denominator = addressable[inventory]
            coverage = row['preempted'] / denominator if denominator else None
            if (row['truly_affected'] != len(truth[inventory]) or row['addressable'] != denominator
                    or not 0 <= row['preempted'] <= denominator or row['coverage'] != coverage
                    or row['tickets_offered'] != 15 * len(truth[inventory]) // 100):
                raise ValueError(f'Saved core outcome disagrees with cohort, counts or budget for {inventory}, {arm}')
            rows.append(row)
    if expected:
        raise ValueError('Missing inventory cells in saved core outcomes')
    return rows


def verify_table(path, calculated, first_key, row_keys):
    """Require exact serialization of the regenerated primary all-year rows."""
    expected = {}
    for row in calculated:
        key = tuple(map(row.__getitem__, row_keys))
        expected[key] = row
    with path.open(newline='') as handle:
        for row in csv.DictReader(handle):
            if row[first_key] != 'primary' or row['publication_year'] != 'all':
                continue
            key = tuple(map(row.__getitem__, row_keys))
            for measure, value in expected.pop(key).items():
                if row[measure] != (str(value) if value is not None else ''):
                    raise ValueError(f'Saved {path.name} differs for {key}, {measure}')
    if expected:
        raise ValueError(f'Missing primary rows in {path.name}')


def named_indicators(saved, named, truth, published, listings, histories):
    """Build the archived named-arm label vectors from saved selection events."""
    indicators = defaultdict(dict)
    for row in saved:
        inventory, arm = row['inventory'], row['arm']
        if inventory not in named:
            continue
        columns = np.array(sorted(truth[inventory]), dtype=np.int32)
        remediation = []
        for column in columns:
            remediation.append(histories[(inventory, arm)].remediation.get(column, 0))
        outcomes = per_cve_outcomes(np.array(remediation), listings[columns], published[columns], LAST)
        labels = outcomes.labelled
        label_publications = published[columns[labels]]
        addressable = outcomes.addressable[labels]
        preempted = outcomes.preempted[labels].astype(np.int8)
        interval = bootstrap(preempted, addressable, label_publications)
        if interval != (row['coverage_lower_95'], row['coverage_upper_95']):
            raise ValueError(f'Saved core coverage interval differs for {inventory}, {arm}')
        indicators[inventory][arm] = (columns[labels], label_publications, addressable, preempted)
    return indicators


def baseline_digests(chain):
    """Fingerprint every saved input used for the core comparisons."""
    digests = {}
    for name in ('definition.json', 'inputs.json', 'inventories.json', 'daily_audit.jsonl.gz', 'outcomes.csv',
                 'contrasts.csv', 'sampled_outcomes.csv', 'sampled_contrasts.csv', 'independent_check.json'):
        digests[name] = sha256_file(chain / name)
    return digests


def verify_baseline(chain, reader, truth_path, inventories, named, truth):
    """Reproduce archived cells and contrasts from their saved outputs without replay."""
    audit_checks, histories = check(chain, reader.directory, truth_path)
    if audit_checks != json.loads((chain / 'independent_check.json').read_text()):
        raise ValueError('Recomputed core audit differs from the saved independent check')
    published, listings = reader.catalog['published'], reader.listings
    saved = read_core_outcomes(chain / 'outcomes.csv', inventories, truth, published, listings)
    indicators = named_indicators(saved, named, truth, published, listings, histories)
    groups = ('scenario', 'arm', 'publication_year')
    distributions = sample_distributions(saved, groups, OUTCOME_METRICS)
    verify_table(chain / 'sampled_outcomes.csv', distributions, 'scenario', ('arm', 'metric'))
    contrasts = collect_contrasts(saved, indicators, FACTORIALS[:1])
    verify_table(chain / 'contrasts.csv', contrasts, 'factorial', ('inventory', 'effect'))
    contrast_distributions = sample_distributions(contrasts, ('factorial', 'effect', 'publication_year'), ('difference',))
    verify_table(chain / 'sampled_contrasts.csv', contrast_distributions, 'factorial', ('effect', 'metric'))
    return saved, indicators, {'passed': True, 'inventory_cells': len(saved),
                               'audited_cells': audit_checks['coverage_cells'], 'audit_days': audit_checks['audit_days'],
                               'sampled_outcome_rows': len(distributions), 'paired_contrast_rows': len(contrasts),
                               'sampled_contrast_rows': len(contrast_distributions)}
