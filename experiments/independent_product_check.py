"""Independent raw-input coverage audit for publication year 2024.

This program does not import the product parsers, reconstruction, build database
or primary coverage implementation. It compares raw Boolean expressions as
immutable tuples, independently parses the archive, and checks dated coverage plus a separate raw terminal-snapshot mode.
"""
import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import gzip
import json
from pathlib import Path
import re
import tarfile
import unicodedata

from vulnasof.signals.files import write_csv, write_json
from vulnasof.signals.reader import SignalReader


def day_number(timestamp):
    instant = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=timezone.utc)
    return instant.astimezone(timezone.utc).date().toordinal()


def independent_match(criteria, vulnerable, bounds):
    fields = []
    field = ''
    escaped = False
    for character in criteria:
        if character == ':' and not escaped:
            fields.append(field)
            field = ''
        else:
            field += character
        escaped = character == '\\' and not escaped
    fields.append(field)
    if len(fields) != 13 or fields[:2] != ['cpe', '2.3'] or fields[2] not in ('a', 'o', 'h', '*', '-'):
        raise ValueError('Malformed raw CPE')
    spelling = ''
    previous_escape = False
    for character in criteria:
        if previous_escape:
            spelling += character
            previous_escape = False
        elif character == '\\':
            spelling += character
            previous_escape = True
        elif not character.isalnum() and character not in '-_.*?:':
            spelling += '\\' + character
        else:
            spelling += character
    return (spelling, vulnerable, *bounds)


def feed_tree(node):
    children = []
    for child in node.get('nodes', []) + node.get('children', []):
        children.append(feed_tree(child))
    matches = []
    for match in node.get('cpeMatch', []):
        bounds = []
        for field in ('versionStartIncluding', 'versionStartExcluding', 'versionEndIncluding', 'versionEndExcluding'):
            bounds.append(match.get(field))
        matches.append(independent_match(match['criteria'], match['vulnerable'], bounds))
    return (node['operator'], node.get('negate', False), tuple(sorted(children, key=repr)), tuple(sorted(matches, key=repr)))


def history_tree(node):
    children = []
    for child in node[2]:
        children.append(history_tree(child))
    return (node[0], node[1], tuple(sorted(children, key=repr)), tuple(sorted(node[3], key=repr)))


def raw_configuration(text):
    if len(text) == 32000:
        raise ValueError('Potential history truncation')
    roots = []
    ancestors = []
    for line in text.splitlines():
        token = line.strip()
        if not token:
            continue
        indentation = len(line) - len(line.lstrip())
        while ancestors and ancestors[-1][0] >= indentation:
            ancestors.pop()
        if token in ('AND', 'OR', 'NOT AND', 'NOT OR'):
            node = [token.split()[-1], token.startswith('NOT '), [], []]
            if ancestors:
                ancestors[-1][1][2].append(node)
            else:
                roots.append(node)
            ancestors.append((indentation, node))
            continue
        if not ancestors:
            raise ValueError('Match without root')
        vulnerable = token.startswith('*')
        if vulnerable:
            token = token[1:]
        parts = token.split(' versions ', 1)
        bounds = [None, None, None, None]
        if len(parts) == 2:
            suffix = parts[1]
            ranges = list(re.finditer(r'(?:^| )(from|up to) \((including|excluding)\) ', suffix))
            if not ranges or ranges[0].start() != 0:
                raise ValueError('Unsupported raw bounds')
            for position, match in enumerate(ranges):
                end = ranges[position + 1].start() if position + 1 < len(ranges) else len(suffix)
                version = suffix[match.end():end]
                index = (0 if match[1] == 'from' else 2) + (match[2] == 'excluding')
                bounds[index] = version
        ancestors[-1][1][3].append(independent_match(parts[0], vulnerable, bounds))
    configurations = []
    for root in roots:
        configurations.append(history_tree(root))
    return sorted(configurations, key=repr)


def tuple_paths(node, expected_matches, path):
    paths = []
    remaining = list(node[3])
    fits = node[0] == 'OR' and not node[1]
    for match in expected_matches:
        if match not in remaining:
            fits = False
            break
        remaining.remove(match)
    if fits:
        paths.append(path)
    for child_index, child in enumerate(node[2]):
        paths.extend(tuple_paths(child, expected_matches, path + (child_index,)))
    return paths


def tuple_replace(node, path, replacement):
    if not path:
        return replacement
    children = list(node[2])
    child_index = path[0]
    child = tuple_replace(children[child_index], path[1:], replacement)
    if child is None:
        del children[child_index]
    else:
        children[child_index] = child
    if not children and not node[3]:
        return None
    return (node[0], node[1], tuple(sorted(children, key=repr)), node[3])


def raw_reverse_edit(roots, remove_roots, restore_roots):
    remaining = list(roots)
    if remove_roots is None:
        remaining.extend(restore_roots or [])
        return remaining, True
    exact = True
    for root in remove_roots:
        if root not in remaining:
            exact = False
            break
        remaining.remove(root)
    if exact:
        remaining.extend(restore_roots or [])
        return remaining, True
    if len(remove_roots) != 1:
        return roots, False
    pattern = remove_roots[0]
    if pattern[0] != 'OR' or pattern[1] or pattern[2] or not pattern[3]:
        return roots, False
    if restore_roots is not None and (len(restore_roots) != 1 or restore_roots[0][0] != 'OR' or restore_roots[0][1] or restore_roots[0][2]):
        return roots, False
    paths = []
    for root_index, root in enumerate(roots):
        paths.extend(tuple_paths(root, pattern[3], (root_index,)))
    if len(paths) != 1:
        return roots, False
    path = paths[0]
    container = roots[path[0]]
    for child_index in path[1:]:
        container = container[2][child_index]
    matches = list(container[3])
    for match in pattern[3]:
        matches.remove(match)
    if restore_roots is not None:
        matches.extend(restore_roots[0][3])
    replacement = ('OR', False, container[2], tuple(sorted(matches, key=repr))) if matches or container[2] else None
    configurations = list(roots)
    root = tuple_replace(configurations[path[0]], path[1:], replacement)
    if root is None:
        del configurations[path[0]]
    else:
        configurations[path[0]] = root
    return configurations, True


def any_match(roots):
    pending = list(roots)
    while pending:
        node = pending.pop()
        if node[3]:
            return True
        pending.extend(node[2])
    return False


def named_affected(record):
    products_present = False
    containers = []
    if 'cna' in record.get('containers', {}):
        containers.append(record['containers']['cna'])
    containers.extend(record.get('containers', {}).get('adp', []))
    metadata = record['cveMetadata']
    if 'datePublished' not in metadata:
        return None
    published = day_number(metadata['datePublished'])
    updated = day_number(metadata.get('dateUpdated', metadata['datePublished']))
    for container in containers:
        if container.get('affected'):
            updated = max(updated, day_number(container.get('providerMetadata', {}).get('dateUpdated', metadata.get('dateUpdated', metadata['datePublished']))))
        for affected in container.get('affected', []):
            explicit = affected.get('defaultStatus') == 'affected'
            for version in affected.get('versions', []):
                explicit = explicit or version.get('status') == 'affected'
            name = affected.get('product', affected.get('packageName', ''))
            words = re.findall(r'[\w*?]+', unicodedata.normalize('NFKC', name).casefold().replace('_', ' '))
            normalized = ''.join(words)
            useful = normalized not in ('', '*', '-', 'tbd', 'na', 'n/a', 'unknown', 'unspecified', 'notapplicable', 'none')
            cpe = False
            for criteria in affected.get('cpes', []):
                try:
                    independent_match(criteria, True, [None] * 4)
                    cpe = True
                except ValueError:
                    pass
            products_present = products_present or (explicit and (useful or cpe))
    return (published, updated, products_present)


def independent_coverage(reader, feeds, history, archive, snapshot_only=False, publication_month=None, affected_histories=None):
    selected = {}
    for column, identifier in enumerate(reader.catalog['identifiers']):
        publication = int(reader.catalog['published'][column])
        if datetime.fromordinal(publication).year == 2024 and (publication_month is None or datetime.fromordinal(publication).strftime('%Y-%m') == publication_month):
            selected[str(identifier)] = (column, publication)
    terminal = {}
    paths = sorted(feeds.glob('nvdcve-2.0-*.json.gz'))
    for path in paths:
        with gzip.open(path, 'rt') as feed_file:
            page = json.load(feed_file)
        for wrapper in page['vulnerabilities']:
            cve = wrapper['cve']
            if cve['id'] not in selected:
                continue
            previous = terminal.get(cve['id'])
            modified = datetime.fromisoformat(cve['lastModified'].replace('Z', '+00:00')).replace(tzinfo=timezone.utc)
            if previous and previous[0] > modified:
                continue
            roots = []
            for configuration in cve.get('configurations', []):
                if 'operator' in configuration:
                    roots.append(feed_tree(configuration))
                else:
                    for node in configuration['nodes']:
                        roots.append(feed_tree(node))
            terminal[cve['id']] = (modified, sorted(roots, key=repr))
        print('Independent feed ' + path.name, flush=True)
    records = {}
    with tarfile.open(archive, 'r|gz') as archive_file:
        for member in archive_file:
            filename = member.name.rsplit('/', 1)[-1]
            if '/cves/' not in member.name or not member.isfile() or not filename.endswith('.json') or filename[:-5] not in selected:
                continue
            with archive_file.extractfile(member) as record_file:
                record = json.load(record_file)
            records[filename[:-5]] = named_affected(record)
    snapshot_counts = Counter()
    for identifier, (column, published) in selected.items():
        nvd = any_match(terminal[identifier][1])
        record = records.get(identifier)
        affected = None if record is None else record[2]
        if not reader._visible(column, day_number('2026-10-26')):
            nvd = affected = False
        snapshot_counts['eligible'] += 1
        snapshot_counts['nvd'] += bool(nvd)
        snapshot_counts['affected'] += bool(affected)
        snapshot_counts['either'] += bool(nvd or affected)
        snapshot_counts['nvd_unknown'] += 0
        snapshot_counts['affected_unknown'] += affected is None
        snapshot_counts['either_unknown'] += not (nvd or affected) and affected is None
    if snapshot_only:
        return {'snapshot': snapshot_counts}
    events = defaultdict(list)
    notice_days = defaultdict(list)
    receipt_days = defaultdict(list)
    for page_number, path in enumerate(sorted(history.glob('*.json.gz'))):
        with gzip.open(path, 'rt') as history_file:
            page = json.load(history_file)
        for wrapper in page['cveChanges']:
            change = wrapper['change']
            identifier = change['cveId']
            if identifier not in selected:
                continue
            day = day_number(change['created'])
            if change['eventName'] == 'New CVE Received':
                receipt_days[identifier].append(day)
            edits = []
            for detail in change.get('details', []):
                if detail['type'] == 'Affected':
                    notice_days[identifier].append(day)
                elif detail['type'] == 'CPE Configuration':
                    edits.append(detail)
            if edits or change['eventName'] == 'New CVE Received':
                events[identifier].append((change['created'], change['cveChangeId'], edits))
        if page_number % 50 == 0:
            print(f'Independent history {page_number}', flush=True)
    totals = defaultdict(Counter)
    cutoff = day_number('2026-10-26')
    for identifier, (column, published) in selected.items():
        roots = list(terminal[identifier][1])
        states = {}
        trust = 0
        for created, change_id, edits in sorted(events[identifier], reverse=True):
            event_day = day_number(created)
            states.setdefault(event_day, any_match(roots))
            for detail in reversed(edits):
                try:
                    action = detail.get('action')
                    if action not in ('Added', 'Removed', 'Changed'):
                        raise ValueError('Missing action')
                    new_roots = raw_configuration(detail['newValue']) if action in ('Added', 'Changed') else None
                    old_roots = raw_configuration(detail['oldValue']) if action in ('Removed', 'Changed') else None
                    roots, verified = raw_reverse_edit(roots, new_roots, old_roots)
                    if not verified:
                        trust = max(trust, event_day)
                except (KeyError, ValueError):
                    trust = max(trust, event_day)
        if receipt_days[identifier] and roots:
            trust = max(trust, min(receipt_days[identifier]))
        baseline = any_match(terminal[identifier][1]) if not events[identifier] and not receipt_days[identifier] else False
        for event_day in sorted(states):
            if event_day <= published:
                baseline = states[event_day]
        states[published] = baseline
        record = records.get(identifier)
        affected_bound = None
        if record:
            affected_bound = max(published, record[0])
            if notice_days[identifier]:
                affected_bound = max(affected_bound, record[1], max(notice_days[identifier]))
        for horizon in ('0', '7', '30', '90', '365', 'final'):
            query_day = cutoff if horizon == 'final' else published + int(horizon)
            if query_day > cutoff:
                continue
            nvd = False
            for event_day in sorted(states):
                if event_day <= query_day:
                    nvd = states[event_day] if event_day >= trust else None
            affected = None if record is None or (notice_days[identifier] and query_day < affected_bound) else bool(query_day >= affected_bound and record[2])
            if affected_histories is not None:
                affected = None
                for event_day, presence in sorted(affected_histories.get(identifier, {}).items()):
                    if event_day <= query_day:
                        affected = presence
            if not reader._visible(column, query_day):
                nvd = affected = False
            counts = totals[horizon]
            counts['eligible'] += 1
            counts['nvd'] += bool(nvd)
            counts['affected'] += bool(affected)
            counts['either'] += bool(nvd or affected)
            counts['nvd_unknown'] += nvd is None
            counts['affected_unknown'] += affected is None
            counts['either_unknown'] += not (nvd or affected) and (nvd is None or affected is None)
    totals['snapshot'] = snapshot_counts
    return totals


def compare_snapshot(counts, primary_path, destination):
    fields = ['eligible', 'nvd', 'affected', 'either', 'nvd_unknown', 'affected_unknown', 'either_unknown']
    with primary_path.open() as primary_file:
        primary = next(row for row in csv.DictReader(primary_file) if row['publication_year'] == '2024')
    differences = []
    values = ['2024', 'snapshot']
    for field in fields:
        values.append(counts[field])
        if int(primary[field]) != counts[field]:
            differences.append([field, int(primary[field]), counts[field]])
    write_csv(destination / 'independent_snapshot_2024.csv', ['publication_year', 'horizon', *fields], [values])
    write_json(destination / 'independent_snapshot_check.json', {'agreement': not differences, 'compared_cells': len(fields), 'differences': differences})
    if differences:
        raise SystemExit('Independent terminal snapshot coverage disagrees')
    print('Independent raw terminal snapshot agrees in all 7 count cells.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('release', 'feeds', 'history', 'archive', 'primary', 'destination'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--snapshot-only', action='store_true')
    arguments = parser.parse_args()
    reader = SignalReader(arguments.release)
    totals = independent_coverage(reader, arguments.feeds, arguments.history, arguments.archive, arguments.snapshot_only)
    if arguments.snapshot_only:
        compare_snapshot(totals['snapshot'], arguments.primary, arguments.destination)
        return
    write_json(arguments.destination / 'independent_raw_counts.json', totals)
    with arguments.primary.open() as primary_file:
        primary_rows = list(csv.DictReader(primary_file))
    differences = []
    rows = []
    fields = ['eligible', 'nvd', 'affected', 'either', 'nvd_unknown', 'affected_unknown', 'either_unknown']
    for row in primary_rows:
        if row['publication_year'] != '2024':
            continue
        horizon = row['horizon']
        counts = ['2024', horizon]
        for field in fields:
            counts.append(totals[horizon][field])
        rows.append(counts)
        for field in fields:
            if int(row[field]) != totals[horizon][field]:
                differences.append([horizon, field, int(row[field]), totals[horizon][field]])
    if len(rows) != 6:
        raise ValueError('Expected six horizons for 2024')
    write_csv(arguments.destination / 'independent_2024.csv', ['publication_year', 'horizon', *fields], rows)
    write_json(arguments.destination / 'independent_check.json', {'agreement': not differences, 'horizons': len(rows), 'compared_cells': len(rows) * len(fields), 'differences': differences})
    if differences:
        raise SystemExit('Independent coverage disagrees; see independent_check.json')
    print('Independent coverage agrees in all 42 count cells (18 coverage cells).')


if __name__ == '__main__':
    main()
