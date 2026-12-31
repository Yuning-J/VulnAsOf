"""Audit publication-day description/CWE fidelity and preservation of pinned files."""
import argparse
from collections import Counter
from datetime import date
import gzip
import json
from pathlib import Path
import sqlite3

import numpy as np

from vulnasof.signals.files import verify_release, write_csv, write_json
from vulnasof.sources.text import read_snapshot_text
from vulnasof.sources.validation import utc_day


def point_groups(path):
    """Stream catalogue-ordered change points without retaining all text in RAM."""
    column = None
    points = []
    with path.open() as points_file:
        for line in points_file:
            point_column, effective_day, value = json.loads(line)
            if column is not None and point_column != column:
                yield column, points
                points = []
            column = point_column
            points.append((effective_day, value))
    if column is not None:
        yield column, points


def index_descriptions(history_directory, database_path, columns, last_day):
    """Index raw English history for comparisons independent of the undo parser."""
    connection = sqlite3.connect(database_path)
    connection.execute('CREATE TABLE descriptions (column_id INTEGER, created TEXT, change_id TEXT, event_name TEXT, details TEXT)')
    outside_catalogue = set()
    coverage = Counter()
    for path in sorted(history_directory.glob('*.json.gz')):
        with gzip.open(path, 'rt') as history_file:
            page = json.load(history_file)
        insertions = []
        for wrapper in page['cveChanges']:
            change = wrapper['change']
            details = []
            for detail in change.get('details', []):
                if detail['type'] == 'Description' and detail.get('lang', 'en') == 'en':
                    details.append(detail)
            if not details:
                continue
            if utc_day(change['created']) > last_day:
                coverage['description_events_after_horizon'] += 1
                continue
            if change['cveId'] not in columns:
                coverage['description_events_outside_catalogue'] += 1
                if change['eventName'] == 'New CVE Received':
                    outside_catalogue.add(change['cveId'])
                continue
            coverage['indexed_description_events'] += 1
            insertions.append((columns[change['cveId']], change['created'], change['cveChangeId'], change['eventName'], json.dumps(details)))
        connection.executemany('INSERT INTO descriptions VALUES (?,?,?,?,?)', insertions)
        connection.commit()
    connection.execute('CREATE INDEX description_order ON descriptions(column_id, created, change_id)')
    connection.commit()
    return connection, {'counts': dict(coverage), 'received_description_cves_outside_catalogue': sorted(outside_catalogue)}


def first_later_change(points, publication_day, publication_value, require_nonempty=False):
    for effective_day, value in points:
        if effective_day > publication_day and value is not None and value != publication_value:
            if not require_nonempty or value:
                return effective_day - publication_day
    return None


def received_comparisons(identifier, publication_day, reconstructed, trust_day, events):
    """Compare origin texts, then independently apply later day-close edits.

    A received-event value is not an unconditional publication-day oracle: its
    event can be on another date or be superseded before publication-day close.
    """
    comparisons = []
    for event_position, event in enumerate(events):
        created, change_id, event_name, details = event
        if event_name != 'New CVE Received':
            continue
        for detail_position, detail in enumerate(details):
            if not isinstance(detail.get('newValue'), str):
                continue
            received_text = detail['newValue']
            expected = received_text
            later_edits = []
            for later_position in range(event_position, len(events)):
                later_created, later_id, later_name, later_details = events[later_position]
                if utc_day(later_created) > publication_day:
                    continue
                for later_detail_position, later_detail in enumerate(later_details):
                    if later_position == event_position and later_detail_position <= detail_position:
                        continue
                    action = later_detail.get('action')
                    if action in ('Added', 'Changed') and isinstance(later_detail.get('newValue'), str):
                        expected = later_detail['newValue']
                        later_edits.append([later_created, later_id, later_detail])
                    elif action == 'Removed':
                        expected = ''
                        later_edits.append([later_created, later_id, later_detail])
            if received_text == reconstructed:
                classification = 'match'
            elif utc_day(created) > publication_day:
                classification = 'received_after_publication_day'
            elif expected == reconstructed and later_edits:
                classification = 'superseded_before_publication_day_close'
            elif trust_day > publication_day and reconstructed is None:
                classification = 'conservative_unknown'
            else:
                classification = 'unexplained'
            comparisons.append({'cve_id': identifier, 'published_day': str(date.fromordinal(publication_day)),
                                'received_created': created, 'received_change_id': change_id,
                                'received_text': received_text, 'reconstructed_publication_text': reconstructed,
                                'independent_day_close_text': expected if utc_day(created) <= publication_day else None,
                                'description_trust_day': str(date.fromordinal(trust_day)) if trust_day else None,
                                'later_edits': later_edits, 'classification': classification})
    return comparisons


def lag_statistics(lags):
    if not lags:
        return {'observed': 0}
    quantiles = np.percentile(lags, [0, 25, 50, 75, 95, 100])
    return {'observed': len(lags), 'minimum': float(quantiles[0]), 'p25': float(quantiles[1]),
            'median': float(quantiles[2]), 'p75': float(quantiles[3]), 'p95': float(quantiles[4]),
            'maximum': float(quantiles[5])}


def description_failures(path):
    failures = {}
    with path.open() as failures_file:
        for line in failures_file:
            column, kind, created, change_id, detail_index, reason = json.loads(line)
            if kind == 'Description':
                failures.setdefault(column, []).append({'created': created, 'change_id': change_id,
                                                        'detail_index': detail_index, 'reason': reason})
    return failures


def description_conflicts(events, snapshot_text):
    """Expose contradictions between consecutive raw states and the snapshot.

    Exact text is retained. A conflict diagnoses source disagreement without
    choosing a replacement value or changing the strict received-text check.
    """
    previous_text = None
    conflicts = []
    for created, change_id, event_name, details in events:
        for detail in details:
            action = detail.get('action')
            old_text = detail.get('oldValue')
            if action in ('Changed', 'Removed') and previous_text is not None and isinstance(old_text, str) and old_text != previous_text:
                conflicts.append({'kind': 'history_chain', 'created': created, 'change_id': change_id,
                                  'previous_history_text': previous_text, 'old_value': old_text})
            if action in ('Added', 'Changed') and isinstance(detail.get('newValue'), str):
                previous_text = detail['newValue']
            elif action == 'Removed':
                previous_text = ''
    if previous_text is not None and previous_text != snapshot_text:
        conflicts.append({'kind': 'history_snapshot_terminal', 'last_history_text': previous_text, 'snapshot_text': snapshot_text})
    return conflicts


def audit_description_release(release, pinned_release, pinned_digest, snapshot_path, history_directory, output):
    """Verify both releases and write yearly counts, exact lag bins and mismatches.

    Outputs require a new directory. Invalid pins, digests or catalogue alignment
    raise ValueError; unexplained text disagreements remain explicit in summary.
    """
    output.mkdir(parents=True, exist_ok=False)
    manifest, digest = verify_release(release)
    pinned, verified_pin = verify_release(pinned_release, pinned_digest)
    unchanged = {}
    for filename, old_digest in pinned['files'].items():
        unchanged[filename] = {'pinned_sha256': old_digest, 'new_sha256': manifest['files'].get(filename),
                               'unchanged': old_digest == manifest['files'].get(filename)}
    write_json(output / 'existing_file_digests.json', unchanged)
    with np.load(release / 'catalog.npz', allow_pickle=False) as catalog:
        identifiers = catalog['identifiers']
    columns = {}
    for column, identifier in enumerate(identifiers):
        columns[str(identifier)] = column
    connection, history_coverage = index_descriptions(history_directory, output / 'description_events.sqlite', columns, manifest['last_day'])
    write_json(output / 'history_coverage.json', history_coverage)
    cursor = connection.execute('SELECT column_id, created, change_id, event_name, details FROM descriptions ORDER BY column_id, created, change_id')
    pending = next(cursor, None)
    descriptions = iter(point_groups(release / 'descriptions.jsonl'))
    cwes = iter(point_groups(release / 'cwes.jsonl'))
    years = {}
    lag_counts = Counter()
    mismatch_classes = Counter()
    failures = description_failures(release / 'text_reconstruction_failures.jsonl')
    point_counts = {'description': 0, 'cwe': 0}
    with (release / 'text_trust.jsonl').open() as trust_file, (output / 'received_mismatches.jsonl').open('w') as mismatches_file, (output / 'cve_fidelity.jsonl').open('w') as cve_file:
        for identifier, publication_day, snapshot_text, snapshot_cwes in read_snapshot_text(snapshot_path, manifest['last_day']):
            column = columns[identifier]
            description_column, description_points = next(descriptions)
            cwe_column, cwe_points = next(cwes)
            trust_column, description_trust, cwe_trust, received = json.loads(next(trust_file))
            if (description_column, cwe_column, trust_column) != (column, column, column):
                raise ValueError('Text files do not follow catalogue order')
            if description_points[0][0] != publication_day or cwe_points[0][0] != publication_day:
                raise ValueError('Missing publication-day text baseline')
            publication_text = description_points[0][1]
            publication_cwes = cwe_points[0][1]
            year = date.fromordinal(publication_day).year
            if year not in years:
                years[year] = {'counts': Counter(), 'description_lags': [], 'cwe_lags': []}
            cohort = years[year]
            counts = cohort['counts']
            counts['cves'] += 1
            counts['description_unknown'] += int(publication_text is None)
            counts['description_unknown_conservative'] += int(publication_text is None and description_trust > publication_day)
            counts['description_absent'] += int(publication_text == '')
            counts['cwe_unknown'] += int(publication_cwes is None)
            counts['no_received_event'] += int(not received)
            description_lag = None
            cwe_lag = None
            if publication_text is not None:
                counts['description_known'] += 1
                counts['description_differs_snapshot'] += int(publication_text != snapshot_text)
                description_lag = first_later_change(description_points, publication_day, publication_text)
                if description_lag is not None:
                    cohort['description_lags'].append(description_lag)
                    lag_counts[(year, 'description_first_change', description_lag)] += 1
            delayed_cwe = publication_cwes == [] and bool(snapshot_cwes)
            counts['cwe_absent_publication_present_snapshot'] += int(delayed_cwe)
            if delayed_cwe:
                cwe_lag = first_later_change(cwe_points, publication_day, [], require_nonempty=True)
                if cwe_lag is not None:
                    cohort['cwe_lags'].append(cwe_lag)
                    lag_counts[(year, 'cwe_first_appearance', cwe_lag)] += 1
            events = []
            while pending is not None and pending[0] == column:
                events.append((pending[1], pending[2], pending[3], json.loads(pending[4])))
                pending = next(cursor, None)
            comparisons = received_comparisons(identifier, publication_day, publication_text, description_trust, events)
            conflicts = description_conflicts(events, snapshot_text) if comparisons else []
            for comparison in comparisons:
                if comparison['classification'] == 'unexplained' and conflicts:
                    if any(conflict['kind'] == 'history_chain' for conflict in conflicts):
                        comparison['classification'] = 'source_history_chain_conflict'
                    else:
                        comparison['classification'] = 'snapshot_history_terminal_conflict'
            if comparisons:
                counts['received_description_cves'] += 1
                counts['received_description_cve_matches'] += int(all(comparison['classification'] == 'match' for comparison in comparisons))
            for comparison in comparisons:
                counts['received_description_comparisons'] += 1
                counts['received_description_matches'] += int(comparison['classification'] == 'match')
                if comparison['classification'] != 'match':
                    mismatch_classes[comparison['classification']] += 1
                    comparison['snapshot_text'] = snapshot_text
                    comparison['source_conflicts'] = conflicts
                    comparison['failed_undos'] = failures.get(column, [])
                    failed_changes = []
                    for created, change_id, event_name, details in events:
                        if any(failure['change_id'] == change_id for failure in comparison['failed_undos']):
                            failed_changes.append({'created': created, 'change_id': change_id, 'details': details})
                    comparison['failed_undo_history'] = failed_changes
                    mismatches_file.write(json.dumps(comparison) + '\n')
            point_counts['description'] += len(description_points)
            point_counts['cwe'] += len(cwe_points)
            cve_file.write(json.dumps({'cve_id': identifier, 'year': year, 'description_unknown': publication_text is None,
                                      'description_differs_snapshot': publication_text != snapshot_text if publication_text is not None else None,
                                      'description_first_change_days': description_lag, 'cwe_delayed': delayed_cwe,
                                      'cwe_first_appearance_days': cwe_lag}) + '\n')
    connection.close()
    yearly_rows = []
    total_counts = Counter()
    for year in sorted(years):
        cohort = years[year]
        total_counts.update(cohort['counts'])
        yearly_rows.append({'year': year, **dict(cohort['counts']),
                            'description_first_change_days': lag_statistics(cohort['description_lags']),
                            'cwe_first_appearance_days': lag_statistics(cohort['cwe_lags'])})
    write_json(output / 'by_publication_year.json', yearly_rows)
    lag_rows = []
    for (year, signal, days), count in sorted(lag_counts.items()):
        lag_rows.append((year, signal, days, count))
    write_csv(output / 'lag_distribution.csv', ('publication_year', 'signal', 'days', 'cves'), lag_rows)
    summary = {'manifest_sha256': digest, 'pinned_manifest_sha256': verified_pin,
               'existing_files': len(unchanged), 'unchanged_existing_files': sum(entry['unchanged'] for entry in unchanged.values()),
               'counts': dict(total_counts), 'change_points': point_counts, 'mismatch_classifications': dict(mismatch_classes),
               'history_coverage': history_coverage}
    write_json(output / 'summary.json', summary)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('release', 'pinned-release', 'snapshot', 'history', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--pinned-digest', required=True)
    options = parser.parse_args()
    summary = audit_description_release(options.release, options.pinned_release, options.pinned_digest,
                                        options.snapshot, options.history, options.output)
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
