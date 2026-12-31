"""Outcome, frontier, listing-lag and paired-contrast tables for saved runs."""
import csv
import json

import numpy as np

from vulnasof.evaluation.bootstrap import holm_adjust, paired_interval
from vulnasof.evaluation.outcomes import frontier_thresholds, listing_lag_mask, per_cve_outcomes, summarize, summarize_fixed_followup
from vulnasof.labels.store import read_labels
from vulnasof.signals.files import write_csv, write_json


def write_outcome_tables(reader, run_directory, table_directory, holdout_day, development_last_day, draws, seed, followup_days):
    table_directory.mkdir(parents=True, exist_ok=True)
    configuration = json.loads((run_directory / 'runs.json').read_text())
    if configuration['release_sha256'] != reader.digest:
        raise ValueError('Schedules belong to a different signal release')
    metadata = configuration['runs']
    schedules = np.load(run_directory / 'schedules.npy', mmap_mode='r', allow_pickle=False)
    labels = read_labels(reader.directory)
    published = reader.catalog['published']
    first_day = reader.manifest['first_day']
    last_day = reader.manifest['last_day']
    primary = published >= first_day
    cohorts = {'pooled': primary, 'development': primary & (published <= development_last_day), 'holdout': published >= holdout_day}
    outcome_rows = []
    lag_rows = []
    followup_rows = []
    per_cve_headers = ['run', 'label_set', 'cve_id', 'published_day', 'label_day', 'remediation_day', 'addressable', 'preempted', 'exposure', 'censored']
    with (table_directory / 'per_cve_outcomes.csv').open('w', newline='') as outcome_file:
        writer = csv.writer(outcome_file)
        writer.writerow(per_cve_headers)
        for run in metadata:
            remediation_days = schedules[run['run']]
            for label_name in ('kev', 'kev_same_cohort', 'earliest_evidence', 'non_kev_reports'):
                if run['policy'] == 'Oracle' and label_name != run['label_set']:
                    continue
                label_days = labels[label_name]
                outcomes = per_cve_outcomes(remediation_days, label_days, published, last_day)
                universe = np.ones(len(published), dtype=bool) if run['population'] == 'legacy' else primary
                for column in np.flatnonzero(outcomes.labelled & universe):
                    writer.writerow([run['run'], label_name, reader.catalog['identifiers'][column], published[column], label_days[column], remediation_days[column], int(outcomes.addressable[column]), int(outcomes.preempted[column]), outcomes.exposure_days[column], int(outcomes.censored[column])])
                evaluation_cohorts = dict(cohorts)
                if run['population'] == 'legacy':
                    evaluation_cohorts['all_publications'] = np.ones(len(published), dtype=bool)
                for cohort_name, cohort in evaluation_cohorts.items():
                    measurements = summarize(remediation_days, label_days, published, last_day, cohort)
                    outcome_rows.append([run['run'], run['policy'], run['capacity'], run['mode'], run['population'], run['seed'], label_name, cohort_name, *measurements.values()])
                    if label_name == 'kev':
                        followup_metrics = summarize_fixed_followup(remediation_days, label_days, published, last_day, cohort, followup_days)
                        followup_rows.append([run['run'], run['policy'], run['capacity'], run['mode'], run['population'], run['seed'], cohort_name, followup_days, *followup_metrics.values()])
                if run['capacity'] in (0.15, 0.2) and label_name == 'kev':
                    for bucket in ('le_0', '1_7', '8_30', '31_90', 'gt_90'):
                        selected = primary & listing_lag_mask(label_days - published, bucket)
                        measurements = summarize(remediation_days, label_days, published, last_day, selected)
                        lag_rows.append([run['run'], run['policy'], run['capacity'], run['mode'], run['population'], run['seed'], bucket, *measurements.values()])
    outcome_headers = ['run', 'policy', 'capacity', 'mode', 'population', 'seed', 'label_set', 'cohort', 'labelled', 'addressable', 'preempted', 'coverage', 'mean_exposure', 'censored']
    write_csv(table_directory / 'seed_outcomes.csv', outcome_headers, outcome_rows)
    aggregate_random(table_directory / 'outcomes.csv', outcome_headers, outcome_rows, (0, 5))
    headline_rows = []
    for row in outcome_rows:
        if row[2] in (0.15, 0.2) and row[3] == 'inflow' and row[4] == 'primary' and row[6] == 'kev':
            headline_rows.append(row)
    aggregate_random(table_directory / 'headline.csv', outcome_headers, headline_rows, (0, 5))
    followup_headers = ['run', 'policy', 'capacity', 'mode', 'population', 'seed', 'cohort', 'followup_days',
                        'eligible_cves', 'labelled', 'addressable', 'preempted', 'coverage', 'mean_exposure', 'censored']
    write_csv(table_directory / 'fixed_followup_seed_outcomes.csv', followup_headers, followup_rows)
    aggregate_random(table_directory / 'fixed_followup.csv', followup_headers, followup_rows, (0, 5))
    lag_headers = ['run', 'policy', 'capacity', 'mode', 'population', 'seed', 'lag_bucket', 'labelled', 'addressable', 'preempted', 'coverage', 'mean_exposure', 'censored']
    aggregate_random(table_directory / 'listing_lag.csv', lag_headers, lag_rows, (0, 5))
    write_frontier(table_directory, outcome_rows)
    write_contrasts(reader, metadata, schedules, labels['kev'], cohorts, table_directory, draws, seed)
    non_kev = primary & (labels['non_kev_reports'] > 0)
    non_kev_rows = []
    for column in np.flatnonzero(non_kev):
        non_kev_rows.append([reader.catalog['identifiers'][column], published[column], labels['non_kev_reports'][column]])
    write_csv(table_directory / 'non_kev_reports.csv', ['cve_id', 'published_day', 'report_day'], non_kev_rows)
    write_json(table_directory / 'statistics.json', {'draws': draws, 'seed': seed, 'primary_capacity': 0.15, 'comparison_capacity': 0.2,
               'followup_days': followup_days, 'followup_listing_interval': 'publication day through follow-up end, inclusive',
               'week_definition': 'Monday through Sunday UTC',
               'coverage_population': 'addressable labelled CVEs', 'exposure_population': 'all labelled CVEs',
               'p_values': 'centered two-sided paired bootstrap; Holm across three contrasts within each cohort/capacity/unit'})


def aggregate_random(path, headers, rows, omitted_positions):
    groups = {}
    numeric_start = headers.index('eligible_cves') if 'eligible_cves' in headers else headers.index('labelled')
    for row in rows:
        key_fields = []
        for position in range(numeric_start):
            if position not in omitted_positions:
                key_fields.append(row[position])
        groups.setdefault(tuple(key_fields), []).append(row)
    aggregated = []
    for group_rows in groups.values():
        first = list(group_rows[0])
        if len(group_rows) > 1:
            for position in omitted_positions:
                first[position] = 'mean'
        for position in range(numeric_start, len(first)):
            values = []
            for row in group_rows:
                if row[position] is not None:
                    values.append(row[position])
            first[position] = float(np.mean(values)) if values else None
        first.append(len(group_rows))
        aggregated.append(first)
    write_csv(path, headers + ['seed_count'], aggregated)


def write_frontier(directory, outcome_rows):
    grouped = {}
    for row in outcome_rows:
        if row[3] == 'inflow' and row[4] == 'primary' and row[6] == 'kev':
            grouped.setdefault((row[1], row[7]), {}).setdefault(row[2], []).append(row[11])
    thresholds = []
    for (policy, cohort), fractions in grouped.items():
        capacities = sorted(fractions)
        coverages = []
        for fraction in capacities:
            values = fractions[fraction]
            coverages.append(float(np.mean(values)) if values[0] is not None else None)
        crossings = frontier_thresholds(capacities, coverages, (0.25, 0.5, 0.75))
        thresholds.append([policy, cohort, *crossings])
    write_csv(directory / 'frontier.csv', ['policy', 'cohort', 'first_c_25_percent', 'first_c_50_percent', 'first_c_75_percent'], thresholds)


def write_contrasts(reader, metadata, schedules, kev_days, cohorts, directory, draws, seed):
    contrasts = (('Snapshot-NIST', 'CVSS-NIST', 'coverage'), ('Two-tier', 'EPSS', 'coverage'), ('Two-tier', 'CVSS-any', 'mean_exposure'))
    matched = {}
    for run in metadata:
        if run['mode'] == 'inflow' and run['population'] == 'primary' and run['label_set'] == 'kev':
            matched[(run['policy'], run['capacity'])] = run['run']
    fractions = set()
    for run in metadata:
        if run['mode'] == 'inflow' and run['population'] == 'primary':
            fractions.add(run['capacity'])
    capacities = sorted(fractions)
    rows = []
    for fraction in capacities:
        for cohort_name, cohort in cohorts.items():
            selected = cohort & (kev_days > 0) & (kev_days <= reader.manifest['last_day'])
            publications = reader.catalog['published'][selected]
            addressable = kev_days[selected] > publications
            for unit in ('week', 'cve'):
                family = []
                probabilities = []
                for first, second, metric in contrasts:
                    first_schedule = schedules[matched[(first, fraction)]]
                    second_schedule = schedules[matched[(second, fraction)]]
                    first_outcomes = per_cve_outcomes(first_schedule, kev_days, reader.catalog['published'], reader.manifest['last_day'])
                    second_outcomes = per_cve_outcomes(second_schedule, kev_days, reader.catalog['published'], reader.manifest['last_day'])
                    if metric == 'coverage':
                        differences = first_outcomes.preempted[selected].astype(float) - second_outcomes.preempted[selected]
                    else:
                        differences = first_outcomes.exposure_days[selected].astype(float) - second_outcomes.exposure_days[selected]
                    statistic = 'coverage' if metric == 'coverage' else 'exposure'
                    point, lower, upper, probability = paired_interval(differences, addressable, publications, statistic, unit, draws, seed)
                    family.append([first, second, metric, fraction, cohort_name, unit, point, lower, upper, probability])
                    probabilities.append(probability)
                adjusted = holm_adjust(probabilities)
                for contrast, probability in zip(family, adjusted):
                    rows.append(contrast + [float(probability)])
    write_csv(directory / 'paired_contrasts.csv', ['first', 'second', 'metric', 'capacity', 'cohort', 'bootstrap_unit', 'difference', 'lower_95', 'upper_95', 'p_value', 'holm_p_value'], rows)
