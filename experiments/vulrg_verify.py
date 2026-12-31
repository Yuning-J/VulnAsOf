"""Verify schedules using a separate direct-sort replay and reconcile artifacts.

This checker does not import the replay engine, policy priorities or VulRG input
adapter. It rebuilds scores, capacity and complete policy states separately.
"""
from datetime import date
from functools import lru_cache
import csv
import json
from pathlib import Path
import re
import sqlite3

from cvss import CVSS3
import numpy as np

from experiments.build_point_in_time_epss import DESTINATION as EPSS_RESULTS, verify_sources
from experiments.vulrg_statistics_check import verify_statistics
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.signals.reader import SignalReader
from vulnasof.sources.msrc import read_msrc
from vulnasof.sources.validation import utc_day

DESTINATION = EPSS_RESULTS / 'vulrg'
RELEASE = EPSS_RESULTS / 'release'


@lru_cache(maxsize=None)
def vector_components(vector):
    assessment = CVSS3(vector)
    return float(assessment.base_score), float(assessment.esc)


def vector_events(directory):
    events = []
    with (directory / 'cvss_vectors.jsonl').open() as handle:
        for line in handle:
            column, day, vectors = json.loads(line)
            candidates = []
            for scorer, version, vector in vectors:
                if version in ('3.0', '3.1'):
                    base, exploitability = vector_components(vector)
                    candidates.append((scorer != 0, version != '3.1', -base, scorer, vector, exploitability))
            value = min(candidates)[-1] if candidates else -1
            events.append((day, column, value))
    events.sort(key=lambda entry: entry[0])
    return events


def replay_check(reader, expected, evidence_days):
    """Re-simulate every saved run, comparing every catalogue remediation day."""
    published = reader.catalog['published']
    first_day = reader.manifest['first_day']
    last_day = reader.manifest['last_day']
    schedules = np.zeros_like(expected['remediation_days'])
    exploitability = np.full(len(published), -1.0)
    events = vector_events(reader.directory)
    position = 0
    selections = 0
    availability = {}
    with (DESTINATION / 'availability.csv').open() as handle:
        availability_rows = list(csv.DictReader(handle))
    with np.load(DESTINATION / 'capacities.npz', allow_pickle=False) as capacity_archive:
        saved_capacities = dict(capacity_archive)
    for day in range(first_day, last_day + 1):
        view = reader.view(day)
        while position < len(events) and events[position][0] <= day:
            effective_day, column, score = events[position]
            exploitability[column] = score
            position += 1
        scores = view.epss.astype(float)
        exploit = exploitability[view.columns]
        evidence = ((evidence_days[view.columns] > 0) & (evidence_days[view.columns] <= day)).astype(float)
        zero_scores = .03 * np.maximum(exploit, 0) + .4 * np.maximum(scores, 0) + .3 * evidence
        rescaled_scores = zero_scores / (.3 * (exploit >= 0) + .4 * (scores >= 0) + .3)
        components = (exploit >= 0).astype(np.int8) + (scores >= 0) + 1
        year = date.fromordinal(day).year
        record_availability(availability, ('publication', '', 0.0, year), components[view.published == day])
        critical = (view.day - view.published <= 3) & (view.cvss[:, 3] >= 90)
        tail = np.where(critical, view.cvss[:, 3], scores)
        two_tier = np.lexsort((view.lexical, -view.published, -tail, -critical.astype(int)))
        ordering = {'Two-tier': two_tier}
        for policy, values in (('CVSS-any', view.cvss[:, 3]), ('EPSS', scores),
                               ('VulRG-Z', zero_scores), ('VulRG-R', rescaled_scores)):
            ordering[policy] = np.lexsort((view.lexical, -view.published, -values))
        arrivals = np.count_nonzero((published >= max(first_day, day - 28)) & (published < day))
        for index, (policy, fraction) in enumerate(zip(expected['policies'], expected['fractions'], strict=True)):
            capacity = round(float(fraction) * arrivals / 28)
            if capacity != saved_capacities[str(float(fraction))][day - first_day]:
                raise ValueError('Daily capacity mismatch')
            available = (view.published >= first_day) & (schedules[index, view.columns] == 0)
            if policy.startswith('Bare-'):
                native = policy[5:]
                known = np.array([], dtype=np.int64)
                remaining = ordering[native][available[ordering[native]]][:capacity]
            else:
                known_order = two_tier[available[two_tier] & view.kev[two_tier]]
                known = known_order[:capacity]
                native_order = ordering[policy]
                remaining = native_order[available[native_order] & ~view.kev[native_order]][:capacity - len(known)]
            chosen = view.columns[np.concatenate((known, remaining))]
            if not policy.startswith('Bare-') and capacity > 0 and np.any(available):
                record_availability(availability, ('backlog_decision', policy, float(fraction), year), components[available])
                record_availability(availability, ('selected_decision', policy, float(fraction), year),
                                    components[np.concatenate((known, remaining))])
            schedules[index, chosen] = day
            selections += len(chosen)
        if (day - first_day) % 200 == 0:
            print('Direct-sort verification day', day - first_day + 1, flush=True)
    if not np.array_equal(schedules, expected['remediation_days']):
        mismatches = np.argwhere(schedules != expected['remediation_days'])
        raise ValueError('Independent schedule mismatch: ' + repr(mismatches[:10]))
    for row in availability_rows:
        key = row['scope'], row['policy'], float(row['capacity']), int(row['year'])
        counts = availability.pop(key)
        if int(row['total']) != counts.sum():
            raise ValueError('Availability denominator mismatch')
        for count in range(4):
            if int(row['components_' + str(count)]) != counts[count]:
                raise ValueError('Availability component count mismatch')
            if not np.isclose(float(row['share_' + str(count)]), counts[count] / counts.sum()):
                raise ValueError('Availability component share mismatch')
    if availability:
        raise ValueError('Missing availability rows')
    return {'runs': len(schedules), 'catalogue_days_compared': int(schedules.size),
            'selected_cves_across_runs': selections, 'all_remediation_days_agree': True,
            'daily_capacities_agree': True, 'availability_rows_recomputed': len(availability_rows)}


def record_availability(tallies, key, components):
    if key not in tallies:
        tallies[key] = np.zeros(4, dtype=np.int64)
    tallies[key] += np.bincount(components, minlength=4)


def verify_sources_and_evidence(reader):
    """Audit retained raw files and independently union the requested sources."""
    provenance = json.loads((reader.directory / 'evidence_sources.json').read_text())
    pins = {}
    stage4 = json.loads(Path('results/stage4/provenance.json').read_text())['sources']
    for filename in ('VulRG_revised_paper.pdf', 'VulRG_supplemental_material_revised.pdf',
                     'VulRG - Supplemental Material.pdf'):
        path = Path('inputs/vulrg_paper') / filename
        checksum = sha256_file(path)
        if checksum != stage4[str(path)]['sha256']:
            raise ValueError('Primary text changed')
        pins[str(path)] = checksum
    source_directory, _, source_count = verify_sources(reader.directory, reader.manifest['first_day'],
                                                       reader.manifest['last_day'])
    raw_sources = json.loads((reader.directory / 'raw_sources.json').read_text())
    for observation in reader.epss_metadata:
        if observation['day'] == observation['source_day']:
            path = source_directory / f"epss_scores-{date.fromordinal(observation['day'])}.csv.gz"
            pins[str(path)] = raw_sources[str(path)]
    assert source_count == reader.manifest['point_in_time_epss']['raw_epss_files_verified']
    msrc_directory = Path(provenance['msrc']['directory'])
    msrc, msrc_provenance = read_msrc(msrc_directory)
    if msrc_provenance != provenance['msrc']:
        raise ValueError('MSRC source provenance differs')
    if msrc != json.loads(Path('results/evidence/msrc_observations.json').read_text()):
        raise ValueError('MSRC cache differs from raw observations')
    for filename, checksum in msrc_provenance['files'].items():
        pins[str(msrc_directory / filename)] = checksum
    first = {}
    cutoff = reader.manifest['last_day']
    adp = json.loads(Path('results/evidence/adp_first_signals.json').read_text())
    for identifier, observations in adp.items():
        if 'poc_or_active' in observations:
            day = observations['poc_or_active']['day']
            if 0 < day <= cutoff:
                first[identifier] = day
    for observation in msrc:
        day = observation['day']
        if day and day <= cutoff:
            identifier = observation['cve']
            first[identifier] = min(first.get(identifier, day), day)
    database = Path(provenance['inthewild']['path'])
    connection = sqlite3.connect('file:' + str(database.resolve()) + '?mode=ro&immutable=1', uri=True)
    try:
        for identifier, timestamp, kind in connection.execute('SELECT id,timeStamp,type FROM exploits'):
            if kind not in ('exploit', 'exploitation') or re.fullmatch(r'CVE-\d{4}-\d{4,}', identifier) is None:
                continue
            day = utc_day(timestamp)
            if 0 < day <= cutoff:
                first[identifier] = min(first.get(identifier, day), day)
    finally:
        connection.close()
    reconstructed = np.zeros(len(reader.listings), dtype=np.int32)
    for column, identifier in enumerate(reader.catalog['identifiers']):
        day = first.get(str(identifier), 0)
        kev = int(reader.listings[column])
        if 0 < kev <= cutoff:
            day = min(day, kev) if day else kev
        reconstructed[column] = day
    np.testing.assert_array_equal(reconstructed, np.load(DESTINATION / 'evidence_days.npy', allow_pickle=False))
    write_json(DESTINATION / 'verification-provenance.json', {'raw_file_sha256': pins,
               'rule': 'Read-only local source verification; no network; dated union matches every catalogue CVE',
               'evidence_array_agrees': True})
    return len(pins)


def check_metrics(reader, archive):
    """Recalculate reported counts and exposures without evaluation helpers."""
    with (DESTINATION / 'outcomes.csv').open() as handle:
        rows = list(csv.DictReader(handle))
    published = reader.catalog['published']
    labels = reader.listings
    complete = published + 60 <= reader.manifest['last_day']
    labelled = complete & (labels >= published) & (labels <= published + 60) & (labels > 0)
    addressable = labelled & (labels > published)
    compared = 0
    for row in rows:
        indices = np.flatnonzero((archive['policies'] == row['policy']) & (archive['fractions'] == float(row['capacity'])))
        schedule = archive['remediation_days'][indices[0]]
        cohort = published >= reader.manifest['first_day']
        if row['cohort'] == 'development':
            cohort &= published < date(2024, 1, 1).toordinal()
        elif row['cohort'] == 'holdout':
            cohort &= published >= date(2024, 1, 1).toordinal()
        elif row['cohort'] != 'pooled':
            year = int(row['cohort'])
            cohort &= (published >= date(year, 1, 1).toordinal()) & (published < date(year + 1, 1, 1).toordinal())
        preempted = addressable & (schedule > 0) & (schedule < labels)
        expected_counts = {'eligible_cves': np.count_nonzero(cohort & complete),
                           'labelled': np.count_nonzero(cohort & labelled),
                           'addressable': np.count_nonzero(cohort & addressable),
                           'preempted': np.count_nonzero(cohort & preempted),
                           'censored': np.count_nonzero(cohort & labelled & ((schedule == 0) | (schedule > published + 60)))}
        for field, count in expected_counts.items():
            if int(row[field]) != count:
                raise ValueError('Outcome count mismatch: ' + repr(row))
        exposure = np.maximum(0, np.minimum(np.where(schedule > 0, schedule, published + 60), published + 60) - labels)
        mean_exposure = exposure[cohort & labelled].mean()
        if not np.isclose(mean_exposure, float(row['mean_exposure']), atol=1e-12):
            raise ValueError('Exposure mismatch')
        compared += 1
    return compared


def main():
    metadata = json.loads((DESTINATION / 'run.json').read_text())
    reader = SignalReader(RELEASE, metadata['release_manifest_sha256'])
    for filename, checksum in metadata['source_pins'].items():
        if sha256_file(Path(filename)) != checksum:
            raise ValueError('Source pin changed: ' + filename)
    raw_files_verified = verify_sources_and_evidence(reader)
    with np.load(DESTINATION / 'schedules.npz', allow_pickle=False) as archive:
        verification = replay_check(reader, archive, np.load(DESTINATION / 'evidence_days.npy', allow_pickle=False))
        verification['outcome_rows_recomputed'] = check_metrics(reader, archive)
        verification.update(verify_statistics(reader, archive, DESTINATION))
    verification['source_pins_verified'] = len(metadata['source_pins'])
    verification['raw_files_verified'] = raw_files_verified
    verification['status'] = 'PASS'
    write_json(DESTINATION / 'checks.json', verification)


if __name__ == '__main__':
    main()
