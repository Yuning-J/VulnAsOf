"""Build, replay and evaluate the first cohort using the frozen specification."""
from datetime import date
import sqlite3

import numpy as np

from vulnasof.engine.kev_quota import prepare_quota_days
from vulnasof.engine.replay import simulate
from vulnasof.engine.run import make_run
from vulnasof.evaluation.bootstrap import holm_adjust, paired_interval
from vulnasof.evaluation.outcomes import fixed_followup_outcomes, summarize_outcomes
from vulnasof.labels.store import read_labels
from vulnasof.prospective.enrolment import analysis_day, read_publications
from vulnasof.prospective.freeze import validate_freeze
from vulnasof.prospective.frozen_daily import build_frozen_daily
from vulnasof.signals.feed_build import build_feed_release
from vulnasof.signals.files import sha256_file, write_csv, write_json
from vulnasof.signals.reader import SignalReader
from vulnasof.signals.window import ReplayWindow
from vulnasof.sources.kev import read_kev
from vulnasof.sources.validation import utc_day


def build_cohort_release(output, inputs, record, first_day, last_day):
    """Use the feed builder with KEV-only labels and an exact warm-up universe."""
    reports = output / 'empty-reports.db'
    connection = sqlite3.connect(reports)
    connection.execute('CREATE TABLE exploits(id TEXT, timeStamp TEXT, source TEXT, type TEXT)')
    connection.close()
    patches = output / 'empty-patches.csv'
    patches.write_text('CVE,Date Patched\n')
    parameters = record['parameters']
    missing_days = []
    for day in parameters['missing_epss_days']:
        missing_days.append(utc_day(day))
    directory = output / 'release'
    digest = build_feed_release(directory, inputs['feeds'], inputs['history'], inputs['epss'], inputs['kev'],
                                reports, patches, inputs['provenance'], first_day, last_day,
                                utc_day(parameters['history_first_day']), last_day, missing_days,
                                catalogue_first_day=first_day, daily_builder=build_frozen_daily)
    reader = SignalReader(directory, digest)
    reader.view(last_day)
    # A historical archive may be newer than the pseudo analysis day. Both the
    # snapshot reference and as-of ranks must use the reconstructed day close.
    catalogue = dict(reader.catalog)
    catalogue['snapshot'] = reader.cvss_scores.copy()
    np.savez(directory / 'catalog.npz', **catalogue)
    manifest = reader.manifest
    manifest['files']['catalog.npz'] = sha256_file(directory / 'catalog.npz')
    manifest['prospective'] = {'code_commit': record['code_commit'], 'code_sha256': record['code_sha256'],
                               'parameters': parameters, 'policies': record['policies'],
                               'contrasts': record['contrasts'], 'versions': record['versions'],
                               'protocol_sha256': record['protocol_sha256'],
                               'first_enrolment_day': record['first_enrolment_day'],
                               'analysis_day': str(date.fromordinal(last_day))}
    write_json(directory / 'manifest.json', manifest)
    return SignalReader(directory, sha256_file(directory / 'manifest.json'))


def verify_cohort_manifest(reader, record, first_day, last_day):
    """Match the built manifest to every frozen choice and the cohort window."""
    manifest = reader.manifest
    if manifest['first_day'] != first_day or manifest['last_day'] != last_day:
        raise ValueError('Release window differs from the cohort window')
    for field in ('code_commit', 'code_sha256', 'parameters', 'policies', 'contrasts', 'versions',
                  'protocol_sha256', 'first_enrolment_day'):
        if manifest['prospective'][field] != record[field]:
            raise ValueError(f'Release manifest differs from frozen {field}')
    published = reader.catalog['published']
    if np.any((published < first_day) | (published > last_day)):
        raise ValueError('Release catalogue extends outside its window')


def replay_policies(reader, record):
    """Reuse existing rankings and quota actions, with a common KEV prefix."""
    parameters = record['parameters']
    fraction = parameters['capacity_fraction']
    size = len(reader.catalog['published'])
    runs = []
    for name in record['policies']:
        if name.startswith('Fixed-quota-'):
            continue
        seeds = parameters['random_seeds'] if name == 'Random' else (-1,)
        for seed in seeds:
            runs.append(make_run(size, name, fraction, 'inflow', 'primary', seed))
    thresholds = parameters['two_tier']
    capacities = simulate(reader, runs, {}, thresholds['age_days'], thresholds['severity'], kev_first=True)
    schedules = []
    names = []
    seeds = []
    for run in runs:
        schedules.append(run.remediation_days)
        names.append(run.policy)
        seeds.append(run.seed)
    days, warmup, possible, quota_capacities = prepare_quota_days(reader, reader.manifest['first_day'], fraction)
    if not np.array_equal(capacities['inflow', fraction, 'primary'], quota_capacities):
        raise ValueError('Quota frontier and ordinary policies have different capacity')
    for quota in range(0, 101, 10):
        repaired = np.zeros(size, dtype=np.int32)
        for queues in days:
            repaired[queues.select(repaired, quota)] = queues.day
        schedules.append(repaired)
        names.append(f'Fixed-quota-{quota}')
        seeds.append(-1)
    if not np.array_equal(schedules[names.index('EPSS')], schedules[names.index('Fixed-quota-0')]):
        raise ValueError('EPSS and zero quota schedules disagree')
    if not np.array_equal(schedules[names.index('Two-tier')], schedules[names.index('Fixed-quota-100')]):
        raise ValueError('Two-tier and full quota schedules disagree')
    return names, seeds, np.stack(schedules), quota_capacities


def write_tables(reader, record, output, names, seeds, schedules, test_contrasts=True):
    """Write descriptive means and the primary tests or sensitivity point differences."""
    published = reader.catalog['published']
    last_day = reader.manifest['last_day']
    followup = record['parameters']['followup_days']
    cohort = (published >= utc_day(record['first_enrolment_day'])) & (published + followup <= last_day)
    labels = read_labels(reader.directory)['kev']
    outcomes = []
    seed_rows = []
    grouped = {}
    for name, seed, schedule in zip(names, seeds, schedules):
        measurements = fixed_followup_outcomes(schedule, labels, published, last_day, followup)
        outcomes.append(measurements)
        summary = summarize_outcomes(measurements, cohort)
        seed_rows.append([name, seed, *summary.values()])
        grouped.setdefault(name, []).append(summary)
    descriptive = []
    for name, summaries in grouped.items():
        means = []
        for field in summaries[0]:
            values = []
            for summary in summaries:
                if summary[field] is not None:
                    values.append(summary[field])
            means.append(float(np.mean(values)) if values else None)
        descriptive.append([name, len(summaries), *means])
    metrics = ['labelled', 'addressable', 'preempted', 'coverage', 'mean_exposure', 'censored']
    write_csv(output / 'descriptive.csv', ['policy', 'seed_count', *metrics], descriptive)
    write_csv(output / 'seed_outcomes.csv', ['policy', 'seed', *metrics], seed_rows)
    selected = cohort & outcomes[0].labelled
    addressable = outcomes[0].addressable[selected]
    contrasts = []
    probabilities = []
    parameters = record['parameters']
    for first, second, metric in record['contrasts']:
        if not np.any(addressable):
            contrasts.append([first, second, metric, None, None, None, None, None])
            continue
        differences = outcomes[names.index(first)].preempted[selected].astype(float)
        differences -= outcomes[names.index(second)].preempted[selected]
        if not test_contrasts:
            point = float(np.mean(differences[addressable]))
            contrasts.append([first, second, metric, point, None, None, None, None])
            continue
        estimate = paired_interval(differences, addressable, published[selected], metric, 'week',
                                   parameters['bootstrap_draws'], parameters['bootstrap_seed'])
        contrasts.append([first, second, metric, *estimate])
        probabilities.append(estimate[3])
    for row, adjusted in zip(contrasts, holm_adjust(probabilities)):
        row.append(float(adjusted))
    write_csv(output / 'contrasts.csv', ['first', 'second', 'metric', 'difference', 'lower_95', 'upper_95',
                                        'p_value', 'holm_p_value'], contrasts)
    return {'evaluated_cves': int(np.count_nonzero(cohort)),
            'labelled': int(np.count_nonzero(selected)),
            'addressable': int(np.count_nonzero(addressable)),
            'last_complete_publication_day': str(date.fromordinal(last_day - followup))}


def run_design(reader, record, output, first_day, test_contrasts):
    """Run fresh policy states from a specified start on the one shared release."""
    output.mkdir()
    window = ReplayWindow(reader, first_day)
    names, seeds, schedules, capacities = replay_policies(window, record)
    np.savez_compressed(output / 'schedules.npz', policies=np.array(names), seeds=np.array(seeds),
                        remediation_days=schedules, identifiers=reader.catalog['identifiers'],
                        offered_capacity=capacities)
    summary = write_tables(reader, record, output, names, seeds, schedules, test_contrasts)
    summary.update({'release_sha256': reader.digest, 'replay_first_day': str(date.fromordinal(first_day)),
                    'hypothesis_tests': test_contrasts,
                    'backlog_publications': int(np.count_nonzero(reader.catalog['published'] >= first_day)),
                    'offered_capacity': int(np.sum(capacities)),
                    'schedules_sha256': sha256_file(output / 'schedules.npz')})
    write_json(output / 'summary.json', summary)
    return summary


def run_analysis(record, repository, protocol, inputs, output, requested_day, historical_dry_run=False):
    """Validate first, then build and evaluate a fresh, non-overwriting run."""
    freeze_day = validate_freeze(record, repository, protocol, historical_dry_run)
    parameters = record['parameters']
    listings = read_kev(inputs['kev'], requested_day)
    trigger, count = analysis_day(read_publications(inputs['feeds']), listings, freeze_day,
                                  parameters['analysis_day_rule'], parameters['followup_days'])
    if trigger != requested_day:
        raise ValueError(f'Analysis day differs from the count rule: expected {date.fromordinal(trigger)}')
    first_day = utc_day(parameters['replay_start_day'])
    warmup_day = utc_day(record['first_enrolment_day']) - parameters['warmup_days']
    if not first_day <= warmup_day <= requested_day:
        raise ValueError('Continuous replay must begin on or before the sensitivity warm-up')
    output.mkdir(parents=True, exist_ok=False)
    write_json(output / 'freeze_record.json', record)
    write_json(output / 'enrolment.json', count)
    reader = build_cohort_release(output, inputs, record, first_day, requested_day)
    if not historical_dry_run and reader.manifest['snapshot']['snapshot_day'] > requested_day + 1:
        raise ValueError('Live analysis cannot use a snapshot after the next UTC day')
    verify_cohort_manifest(reader, record, first_day, requested_day)
    designs = {}
    designs['primary'] = run_design(reader, record, output / 'primary', first_day, True)
    designs['sensitivity'] = run_design(reader, record, output / 'sensitivity', warmup_day, False)
    summary = {'historical_dry_run': historical_dry_run, 'release_sha256': reader.digest,
                    'freeze_record_sha256': sha256_file(output / 'freeze_record.json'),
                    'analysis_day': str(date.fromordinal(requested_day)),
                    'trigger_day': requested_day - freeze_day - 1,
                    'replay_first_day': str(date.fromordinal(first_day)),
                    'first_enrolment_day': record['first_enrolment_day'],
                    'release_cves': len(reader.catalog['published']), 'designs': designs}
    write_json(output / 'summary.json', summary)
    return summary
