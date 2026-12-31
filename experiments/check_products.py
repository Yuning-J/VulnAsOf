"""Four real-data product audits; the fifth has an independent implementation."""
import argparse
from collections import Counter, defaultdict
from datetime import date
import json
import hashlib
from pathlib import Path
import sqlite3
import statistics

from vulnasof.asof.product_reconstruction import value_on
from vulnasof.asof.configuration_edits import edit_partial_or
from vulnasof.labels.store import read_labels
from vulnasof.signals.files import sha256_file, write_csv, write_json
from vulnasof.signals.products import product_events
from vulnasof.signals.reader import SignalReader
from vulnasof.sources.affected_products import has_affected
from vulnasof.sources.product_history import canonical_key, has_cpe
from vulnasof.sources.validation import utc_day


def point_groups(path):
    """Yield each catalogue column's chronologically ordered facts."""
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


def compact_points(points, predicate):
    presence = []
    for day, value in points:
        presence.append((day, None if value is None else predicate(value)))
    return presence


def visible_value(reader, column, points, day):
    if not reader._visible(column, day):
        return False
    return value_on(points, day)


def first_presence(reader, column, points, cutoff):
    candidates = []
    for day, present in points:
        if day <= cutoff and present and reader._visible(column, day):
            candidates.append(day)
    for retired_column, retired_day, resumed_day in reader.rejection_pauses:
        if retired_column == column and resumed_day <= cutoff and value_on(points, resumed_day) and reader._visible(column, resumed_day):
            candidates.append(resumed_day)
    return min(candidates) if candidates else None


def quantile(delays, fraction):
    if not delays:
        return ''
    ordered = sorted(delays)
    return ordered[round((len(ordered) - 1) * fraction)]


def delay_summary(observations):
    """Observed quantiles and a Kaplan–Meier median with administrative censoring."""
    observed = []
    events = Counter()
    censored = Counter()
    for duration, event in observations:
        if event:
            observed.append(duration)
            events[duration] += 1
        else:
            censored[duration] += 1
    at_risk = len(observations)
    survival = 1.0
    median = ''
    for duration in sorted(set(events) | set(censored)):
        if events[duration]:
            survival *= 1 - events[duration] / at_risk
            if median == '' and survival <= 0.5:
                median = duration
        at_risk -= events[duration] + censored[duration]
    return [len(observations), len(observed), len(observations) - len(observed),
            quantile(observed, .25), statistics.median(observed) if observed else '', quantile(observed, .75), median]


def forward_configuration(configurations, detail):
    """Forward edits have separate precondition checks from the undo code."""
    roots = list(configurations)
    if detail['error']:
        return roots, detail['error']
    failure = None
    if detail['action'] in ('Changed', 'Removed'):
        for root in detail['old']:
            if root not in roots:
                replacement, partial_failure = edit_partial_or(configurations, detail['old'], detail['new'])
                if partial_failure is None:
                    return replacement, None
                failure = 'old root absent'
            else:
                roots.remove(root)
    if detail['action'] in ('Changed', 'Added'):
        roots.extend(detail['new'])
    return sorted(roots, key=canonical_key), failure


def flattened_matches(roots, mode):
    signatures = Counter()
    pending = list(roots)
    while pending:
        node = pending.pop()
        pending.extend(node['children'])
        for match in node['matches']:
            fields = dict(match)
            if mode in ('without_flags', 'criteria_only'):
                del fields['vulnerable']
            if mode == 'criteria_only':
                fields = {'criteria': match['criteria']}
            signatures[canonical_key(fields)] += 1
    return signatures


def disagreement_cause(forward, reverse):
    forward_matches = flattened_matches(forward, 'full')
    reverse_matches = flattened_matches(reverse, 'full')
    if forward_matches == reverse_matches:
        return 'configuration_grouping_difference'
    if flattened_matches(forward, 'without_flags') == flattened_matches(reverse, 'without_flags'):
        return 'vulnerable_flag_difference'
    if flattened_matches(forward, 'criteria_only') == flattened_matches(reverse, 'criteria_only'):
        return 'version_bounds_or_flags_difference'
    if not forward_matches - reverse_matches:
        return 'unmentioned_terminal_matches'
    if not reverse_matches - forward_matches:
        return 'forward_extra_matches'
    return 'different_criteria'


def audit_fidelity(reader, connection, destination):
    """Replay independently from empty origin or the first event's old state.

    Comparisons include every configuration event day inside the release horizon.
    Unknown reverse states and forward precondition failures are reported apart
    from disagreements between two independently trusted states.
    """
    counts = defaultdict(Counter)
    classes = Counter()
    causes = Counter()
    examples = defaultdict(list)
    with (destination / 'fidelity_disagreements.jsonl').open('w') as disagreement_file:
        for column, points in point_groups(reader.directory / 'configurations.jsonl'):
            events = list(reversed(product_events(connection, column)))
            configuration_events = []
            for event in events:
                if event['event_name'] == 'New CVE Received' or any(detail['kind'] == 'CPE Configuration' for detail in event['details']):
                    configuration_events.append(event)
            if not configuration_events:
                continue
            year = date.fromordinal(int(reader.catalog['published'][column])).year
            counts[year]['cves'] += 1
            value = []
            has_received = bool(events and events[0]['event_name'] == 'New CVE Received')
            first_detail = None
            for event in configuration_events:
                for detail in event['details']:
                    if detail['kind'] == 'CPE Configuration':
                        first_detail = detail
                        break
                if first_detail is not None:
                    break
            if not has_received and first_detail is not None and first_detail['old'] is not None:
                value = first_detail['old']
                counts[year]['old_value_seed'] += 1
            else:
                counts[year]['empty_seed'] += 1
            forward_failed = False
            for event_index, event in enumerate(configuration_events):
                event_day = utc_day(event['created'])
                for detail in event['details']:
                    if detail['kind'] == 'CPE Configuration':
                        value, failure = forward_configuration(value, detail)
                        forward_failed = forward_failed or failure is not None
                if event_index + 1 < len(configuration_events) and utc_day(configuration_events[event_index + 1]['created']) == event_day:
                    continue
                if event_day > reader.manifest['last_day'] or event_day < reader.catalog['published'][column]:
                    continue
                reverse = value_on(points, event_day)
                counts[year]['event_days'] += 1
                if reverse is None:
                    category = 'reverse_unknown'
                elif forward_failed:
                    category = 'forward_precondition_failed'
                elif reverse == value:
                    counts[year]['agree'] += 1
                    continue
                else:
                    forward_roots = Counter()
                    reverse_roots = Counter()
                    for root in value:
                        forward_roots[canonical_key(root)] += 1
                    for root in reverse:
                        reverse_roots[canonical_key(root)] += 1
                    if not forward_roots - reverse_roots:
                        category = 'reverse_extra_roots'
                    elif not reverse_roots - forward_roots:
                        category = 'reverse_missing_roots'
                    else:
                        category = 'different_roots'
                cause = category if category in ('reverse_unknown', 'forward_precondition_failed') else disagreement_cause(value, reverse)
                causes[cause] += 1
                counts[year][category] += 1
                classes[category] += 1
                evidence = {'cve_id': str(reader.catalog['identifiers'][column]), 'day': date.fromordinal(event_day).isoformat(),
                            'class': category, 'cause': cause, 'seed': 'received' if has_received else ('old_partial' if first_detail is not None and first_detail['old'] is not None else 'empty'), 'change_id': event['change_id'], 'forward_root_count': len(value),
                            'reverse_root_count': None if reverse is None else len(reverse),
                            'forward_sha256': hashlib.sha256(canonical_key(value).encode()).hexdigest(),
                            'reverse_sha256': hashlib.sha256(canonical_key(reverse).encode()).hexdigest()}
                disagreement_file.write(json.dumps(evidence, separators=(',', ':')) + '\n')
                if len(examples[category]) < 3:
                    examples[category].append(dict(evidence, forward=value, reverse=reverse))
            if column % 50000 == 0:
                print(f'Fidelity column {column}', flush=True)
    headers = ['publication_year', 'cves', 'empty_seed', 'old_value_seed', 'event_days', 'agree', 'reverse_unknown', 'forward_precondition_failed', 'reverse_extra_roots', 'reverse_missing_roots', 'different_roots']
    rows = []
    for year, totals in sorted(counts.items()):
        row = [year]
        for field in headers[1:]:
            row.append(totals[field])
        rows.append(row)
    write_csv(destination / 'fidelity.csv', headers, rows)
    write_json(destination / 'fidelity_classes.json', {'counts': dict(classes), 'causes': dict(causes), 'examples': dict(examples)})
    return rows


def audit_coverage(reader, destination):
    labels = read_labels(reader.directory)
    coverage = defaultdict(Counter)
    exploitation = defaultdict(Counter)
    year_delays = defaultdict(list)
    month_delays = defaultdict(list)
    month90 = defaultdict(Counter)
    first_days = []
    cutoff = date(2026, 10, 26).toordinal()
    configuration_groups = point_groups(reader.directory / 'configurations.jsonl')
    affected_groups = point_groups(reader.directory / 'affected_products.jsonl')
    for (column, configurations), (affected_column, affected) in zip(configuration_groups, affected_groups, strict=True):
        if column != affected_column:
            raise ValueError('Product files disagree on catalogue order')
        published = int(reader.catalog['published'][column])
        year = date.fromordinal(published).year
        month = date.fromordinal(published).isoformat()[:7]
        nvd_points = compact_points(configurations, has_cpe)
        affected_points = compact_points(affected, has_affected)
        first = first_presence(reader, column, nvd_points, cutoff)
        observation = (cutoff - published if first is None else first - published, first is not None)
        year_delays[year].append(observation)
        if 2023 <= year <= 2026:
            month_delays[month].append(observation)
            if published + 90 <= cutoff:
                month90[month]['eligible'] += 1
                if first is None or first > published + 90:
                    month90[month]['no_first_cpe_90'] += 1
        first_days.append([str(reader.catalog['identifiers'][column]), published, first, cutoff, first is None])
        for horizon in (0, 7, 30, 90, 365, 'final'):
            day = cutoff if horizon == 'final' else published + horizon
            if day > cutoff:
                continue
            nvd = visible_value(reader, column, nvd_points, day)
            cna = visible_value(reader, column, affected_points, day)
            totals = coverage[(year, str(horizon))]
            totals['eligible'] += 1
            totals['nvd'] += bool(nvd)
            totals['affected'] += bool(cna)
            totals['either'] += bool(nvd or cna)
            totals['nvd_unknown'] += nvd is None
            totals['affected_unknown'] += cna is None
            totals['either_unknown'] += not (nvd or cna) and (nvd is None or cna is None)
        if labels['kev'][column] > 0 and published >= reader.manifest['first_day']:
            moments = [('publication', published), ('evidence', int(labels['evidence_all'][column])), ('kev_listing', int(labels['kev'][column]))]
            for moment, day in moments:
                totals = exploitation[(year, moment)]
                if day <= 0:
                    totals['missing_label'] += 1
                    continue
                if day > cutoff:
                    totals['outside_horizon'] += 1
                    continue
                totals['eligible'] += 1
                totals['before_publication'] += day < published
                nvd = visible_value(reader, column, nvd_points, day)
                cna = visible_value(reader, column, affected_points, day)
                totals['nvd'] += bool(nvd)
                totals['affected'] += bool(cna)
                totals['either'] += bool(nvd or cna)
    fields = ['eligible', 'nvd', 'affected', 'either', 'nvd_unknown', 'affected_unknown', 'either_unknown']
    rows = []
    for year in sorted(year_delays):
        for horizon in ('0', '7', '30', '90', '365', 'final'):
            counts = coverage[(year, horizon)]
            row = [year, horizon]
            for field in fields:
                row.append(counts[field])
            rows.append(row)
    write_csv(destination / 'coverage.csv', ['publication_year', 'horizon', *fields], rows)
    kev_rows = []
    kev_fields = ['eligible', 'nvd', 'affected', 'either', 'before_publication', 'outside_horizon', 'missing_label']
    for year, moment in sorted(exploitation):
        row = [year, moment]
        for field in kev_fields:
            row.append(exploitation[(year, moment)][field])
        kev_rows.append(row)
    write_csv(destination / 'kev_coverage.csv', ['publication_year', 'moment', *kev_fields], kev_rows)
    coverage_row_count = len(rows)
    delay_headers = ['publication_year', 'total', 'observed', 'censored', 'p25_observed', 'median_observed', 'p75_observed', 'km_median']
    delay_rows = []
    for year, observations in sorted(year_delays.items()):
        delay_rows.append([year, *delay_summary(observations)])
    write_csv(destination / 'first_cpe_delays.csv', delay_headers, delay_rows)
    month_rows = []
    for month, observations in sorted(month_delays.items()):
        month_rows.append([month, *delay_summary(observations), month90[month]['eligible'], month90[month]['no_first_cpe_90']])
    write_csv(destination / 'backlog_monthly.csv', ['publication_month', *delay_headers[1:], 'eligible_90', 'without_first_cpe_90'], month_rows)
    write_json(destination / 'first_cpe_days.json', first_days)
    return {'catalogue_cves': len(first_days), 'coverage_rows': coverage_row_count, 'kev_rows': len(kev_rows), 'monthly_rows': len(month_rows)}


def audit_snapshot_coverage(reader, connection, destination):
    """Measure terminal feed/archive products separately from the day-26 view."""
    counts = defaultdict(Counter)
    for column, published in enumerate(reader.catalog['published']):
        year = date.fromordinal(int(published)).year
        totals = counts[year]
        totals['eligible'] += 1
        configurations = json.loads(connection.execute('SELECT value FROM configurations WHERE column_id=?', (column,)).fetchone()[0])
        row = connection.execute('SELECT value FROM affected WHERE column_id=?', (column,)).fetchone()
        record = json.loads(row[0]) if row else None
        nvd = has_cpe(configurations)
        affected = None if record is None else has_affected(record['products'])
        if not reader._visible(column, reader.manifest['last_day']):
            nvd = affected = False
        totals['nvd'] += bool(nvd)
        totals['affected'] += bool(affected)
        totals['either'] += bool(nvd or affected)
        totals['nvd_unknown'] += 0
        totals['affected_unknown'] += affected is None
        totals['either_unknown'] += not (nvd or affected) and affected is None
    fields = ['eligible', 'nvd', 'affected', 'either', 'nvd_unknown', 'affected_unknown', 'either_unknown']
    rows = []
    for year in sorted(counts):
        row = [year]
        for field in fields:
            row.append(counts[year][field])
        rows.append(row)
    write_csv(destination / 'snapshot_coverage.csv', ['publication_year', *fields], rows)


def audit_rules(reader, destination):
    counts = defaultdict(Counter)
    with (reader.directory / 'product_trust.jsonl').open() as trust_file:
        for line in trust_file:
            column, nvd_trust, branch, affected_trust, affected_branch = json.loads(line)
            year = date.fromordinal(int(reader.catalog['published'][column])).year
            counts[year]['total'] += 1
            counts[year][branch] += 1
            counts[year][affected_branch] += 1
            counts[year]['nvd_failed_cves'] += bool(nvd_trust)
            counts[year]['affected_bounded_cves'] += bool(affected_trust)
    fields = ['total', 'received_empty_origin', 'events_empty_baseline', 'no_events_final_at_publication', 'nvd_failed_cves', 'publication_assumption', 'opaque_history_terminal_bound', 'record_missing']
    rows = []
    for year, totals in sorted(counts.items()):
        row = [year]
        for field in fields:
            row.append(totals[field])
        rows.append(row)
    write_csv(destination / 'rule_counts.csv', ['publication_year', *fields], rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--parent', type=Path, required=True)
    arguments = parser.parse_args()
    reader = SignalReader(arguments.directory / 'release')
    connection = sqlite3.connect(arguments.directory / 'products.sqlite')
    audit_snapshot_coverage(reader, connection, arguments.directory)
    audit_rules(reader, arguments.directory)
    audit_snapshot_coverage(reader, connection, arguments.directory)
    summary = audit_coverage(reader, arguments.directory)
    audit_fidelity(reader, connection, arguments.directory)
    connection.close()
    parent_manifest = json.loads((arguments.parent / 'manifest.json').read_text())
    if sha256_file(arguments.parent / 'manifest.json') != reader.manifest['products']['parent_manifest_sha256']:
        raise ValueError('Parent manifest does not match product release')
    preservation = {}
    for filename, digest in parent_manifest['files'].items():
        if reader.manifest['files'][filename] != digest:
            raise ValueError('Inherited file differs: ' + filename)
        preservation[filename] = digest
    write_json(arguments.directory / 'inherited_files.json', preservation)
    summary['manifest_sha256'] = reader.digest
    summary['inherited_files_identical'] = True
    summary['inherited_file_count'] = 0
    # Every inherited digest is pinned by the parent manifest supplied to the build.
    for filename in reader.manifest['files']:
        if filename not in ('configurations.jsonl', 'affected_products.jsonl', 'product_trust.jsonl', 'product_reconstruction_failures.jsonl', 'affected_notices.jsonl', 'product_sources.json'):
            summary['inherited_file_count'] += 1
    write_json(arguments.directory / 'checks_summary.json', summary)


if __name__ == '__main__':
    main()
