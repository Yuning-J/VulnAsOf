"""Run the fixed offline VulRG rule beside the continuous replay controls."""
from datetime import date
import argparse
import csv
import json
from pathlib import Path
import platform
import time

import numpy as np

from experiments.vulrg_availability import AvailabilityAudit
from experiments.vulrg_inputs import evidence_dates
from vulnasof.engine.replay import simulate
from vulnasof.engine.run import make_run
from vulnasof.evaluation.bootstrap import holm_adjust, paired_interval
from vulnasof.evaluation.outcomes import fixed_followup_outcomes, summarize_fixed_followup
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.signals.reader import SignalReader
from vulnasof.signals.vulrg import VulrgSignals

DESTINATION = Path('results/epss/vulrg')
RELEASE = Path('results/epss/release')
DEFINITION = Path('results/vulrg/definition.json')
BASELINES = ('CVSS-any', 'EPSS', 'Two-tier')
VARIANTS = ('VulRG-Z', 'VulRG-R')


def write_csv(path, rows):
    with path.open('w', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def cohort_masks(reader):
    published = reader.catalog['published']
    primary = published >= reader.manifest['first_day']
    masks = {'pooled': primary,
             'development': primary & (published < date(2024, 1, 1).toordinal()),
             'holdout': primary & (published >= date(2024, 1, 1).toordinal())}
    for year in range(2021, 2027):
        masks[str(year)] = primary & (published >= date(year, 1, 1).toordinal()) & (published < date(year + 1, 1, 1).toordinal())
    return masks


def collect_outcomes(reader, runs):
    published = reader.catalog['published']
    last_day = reader.manifest['last_day']
    cohorts = cohort_masks(reader)
    descriptions = []
    contrasts = []
    outcomes = {}
    for run in runs:
        name = run.policy
        if run.label_set == 'bare':
            name = 'Bare-' + name
        outcomes[(run.fraction, name)] = fixed_followup_outcomes(
            run.remediation_days, reader.listings, published, last_day, 60)
        for cohort_name, cohort in cohorts.items():
            summary = summarize_fixed_followup(run.remediation_days, reader.listings, published, last_day, cohort, 60)
            outcome = outcomes[(run.fraction, name)]
            labelled = cohort & outcome.labelled
            point, lower, upper, probability = paired_interval(
                outcome.preempted[labelled].astype(float), outcome.addressable[labelled], published[labelled],
                'coverage', 'week', 10000, 20261122)
            exposure_point, exposure_lower, exposure_upper, exposure_probability = paired_interval(
                outcome.exposure_days[labelled].astype(float), outcome.addressable[labelled], published[labelled],
                'exposure', 'week', 10000, 20261122)
            descriptions.append({'policy': name, 'capacity': run.fraction, 'cohort': cohort_name,
                                 **summary, 'coverage_lower_95': lower, 'coverage_upper_95': upper,
                                 'exposure_lower_95': exposure_lower, 'exposure_upper_95': exposure_upper})
    for capacity in (0.15, 0.20):
        for cohort_name, cohort in cohorts.items():
            family = []
            probabilities = []
            for variant in VARIANTS:
                first = outcomes[(capacity, variant)]
                labelled = cohort & first.labelled
                for baseline in BASELINES:
                    second = outcomes[(capacity, baseline)]
                    differences = first.preempted[labelled].astype(float) - second.preempted[labelled]
                    point, lower, upper, probability = paired_interval(
                        differences, first.addressable[labelled], published[labelled],
                        'coverage', 'week', 10000, 20261122)
                    family.append({'capacity': capacity, 'cohort': cohort_name, 'first': variant, 'second': baseline,
                                   'difference': point, 'lower_95': lower, 'upper_95': upper, 'p_value': probability})
                    probabilities.append(probability)
            for row, adjusted in zip(family, holm_adjust(probabilities), strict=True):
                row['holm_p_value'] = float(adjusted)
                contrasts.append(row)
    return descriptions, contrasts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release-sha256', required=True)
    parser.add_argument('--summarize-only', action='store_true', help='Recalculate intervals from saved schedules')
    arguments = parser.parse_args()
    reader = SignalReader(RELEASE, arguments.release_sha256)
    if reader.manifest['schema_version'] != 7:
        raise ValueError('VulRG replay requires point-in-time EPSS from schema 7')
    if arguments.summarize_only:
        summarize_saved(reader)
        return
    started = time.monotonic()
    DESTINATION.mkdir(parents=True, exist_ok=True)
    definition = json.loads(DEFINITION.read_text())
    pins = {str(DEFINITION): sha256_file(DEFINITION)}
    evidence, evidence_metadata = evidence_dates(reader, pins)
    np.save(DESTINATION / 'evidence_days.npy', evidence, allow_pickle=False)
    signals = VulrgSignals(RELEASE, len(reader.listings), evidence)
    audit = AvailabilityAudit(signals)
    common_runs = []
    bare_runs = []
    for capacity in (0.15, 0.20):
        for policy in (*BASELINES, *VARIANTS):
            common_runs.append(make_run(len(reader.listings), policy, capacity, 'inflow', 'primary', -1))
        for policy in BASELINES:
            bare_runs.append(make_run(len(reader.listings), policy, capacity, 'inflow', 'primary', -1, 'bare'))
    capacities = simulate(reader, common_runs, {}, 3, 9.0, kev_first=True,
                          extra_priorities=audit.priorities, decision_observer=audit.decisions)
    simulate(reader, bare_runs, {}, 3, 9.0)
    runs = common_runs + bare_runs
    schedules = []
    policies = []
    fractions = []
    for run in runs:
        schedules.append(run.remediation_days)
        policies.append(('Bare-' if run.label_set == 'bare' else '') + run.policy)
        fractions.append(run.fraction)
    np.savez_compressed(DESTINATION / 'schedules.npz', remediation_days=np.array(schedules),
                        policies=np.array(policies), fractions=np.array(fractions), identifiers=reader.catalog['identifiers'])
    capacity_columns = {}
    for key, offered in capacities.items():
        capacity_columns[str(key[1])] = offered
    np.savez_compressed(DESTINATION / 'capacities.npz', **capacity_columns)
    write_csv(DESTINATION / 'availability.csv', audit.rows())
    descriptions, contrasts = collect_outcomes(reader, runs)
    write_csv(DESTINATION / 'outcomes.csv', descriptions)
    write_csv(DESTINATION / 'contrasts.csv', contrasts)
    code = {}
    for directory in ('vulnasof', 'experiments'):
        for path in sorted(Path(directory).rglob('*.py')):
            code[str(path)] = sha256_file(path)
    write_json(DESTINATION / 'run.json', {'definition': definition, 'source_pins': pins, 'code_sha256': code,
               'release_manifest_sha256': reader.digest, 'evidence': evidence_metadata,
               'python': platform.python_version(), 'numpy': np.__version__,
               'runtime_seconds': time.monotonic() - started, 'runs': len(runs),
               'first_day': str(date.fromordinal(reader.manifest['first_day'])),
               'last_day': str(date.fromordinal(reader.manifest['last_day'])),
               'last_complete_publication': str(date.fromordinal(reader.manifest['last_day'] - 60))})


def summarize_saved(reader):
    """Rebuild descriptive statistics without changing saved policy decisions."""
    metadata = json.loads((DESTINATION / 'run.json').read_text())
    if metadata['release_manifest_sha256'] != reader.digest:
        raise ValueError('Saved VulRG schedules belong to a different release')
    runs = []
    with np.load(DESTINATION / 'schedules.npz', allow_pickle=False) as archive:
        for policy, fraction, schedule in zip(archive['policies'], archive['fractions'], archive['remediation_days'], strict=True):
            bare = policy.startswith('Bare-')
            run = make_run(len(reader.listings), policy[5:] if bare else str(policy), float(fraction),
                           'inflow', 'primary', -1, 'bare' if bare else 'kev')
            run.remediation_days = schedule
            runs.append(run)
    descriptions, contrasts = collect_outcomes(reader, runs)
    write_csv(DESTINATION / 'outcomes.csv', descriptions)
    write_csv(DESTINATION / 'contrasts.csv', contrasts)
    code = {}
    for directory in ('vulnasof', 'experiments'):
        for path in sorted(Path(directory).rglob('*.py')):
            code[str(path)] = sha256_file(path)
    metadata['summary_code_sha256'] = code
    write_json(DESTINATION / 'run.json', metadata)


if __name__ == '__main__':
    main()
