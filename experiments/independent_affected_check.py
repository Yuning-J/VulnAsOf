"""Independent month audit: raw Git records + separate raw NVD tree reconstruction.

No primary affected parser, bounded walker, database, point builder, coverage or
normalisation function is imported. The existing independent NVD audit supplies
its separately written raw tuple/tree parser, reverse loop and presence checks.
"""
import argparse
from collections import defaultdict
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import unicodedata

from experiments.independent_product_check import independent_coverage, independent_match
from vulnasof.signals.files import write_csv, write_json
from vulnasof.signals.reader import SignalReader

LIMIT = 'a7a63eae47e4810785c55f3a3aaefe6bc0070f14'
FIELDS = ['eligible', 'nvd', 'affected', 'either', 'nvd_unknown', 'affected_unknown', 'either_unknown']


def projection(record):
    entries = []
    containers = record.get('containers', {})
    sources = [('cna', containers['cna'])] if 'cna' in containers else []
    sources += [('adp', c) for c in containers.get('adp', [])]
    present = False
    for source, container in sources:
        for affected in container.get('affected', []):
            entries.append([source, container.get('providerMetadata', {}).get('orgId', ''), affected])
            explicit = affected.get('defaultStatus') == 'affected' or any(v.get('status') == 'affected' for v in affected.get('versions', []))
            name = affected.get('product', affected.get('packageName', ''))
            normal = ''.join(re.findall(r'[\w*?]+', unicodedata.normalize('NFKC', name).casefold().replace('_', ' ')))
            useful = normal not in ('', '*', '-', 'tbd', 'na', 'unknown', 'unspecified', 'notapplicable', 'none')
            cpe = False
            for criteria in affected.get('cpes', []):
                try:
                    independent_match(criteria, True, [None] * 4)
                    cpe = True
                except ValueError:
                    pass
            present = present or (explicit and (useful or cpe))
    return sorted(entries, key=lambda x: json.dumps(x, sort_keys=True)), present


def read_raw_git(clone, selected):
    prefix = ['git', '--no-replace-objects', '-c', 'protocol.allow=never', '--git-dir=' + str(clone)]
    values, presence = defaultdict(dict), defaultdict(dict)
    # This script accepts no revision argument. Only the fixed bound is read.
    command = prefix + ['log', LIMIT, '--reverse', '--topo-order', '--root', '--no-renames', '--diff-merges=first-parent', '--format=COMMIT %H %ct', '--raw', '--no-abbrev']
    commits = blobs = 0
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as log, subprocess.Popen(prefix + ['cat-file', '--batch'], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as batch:
        for line in log.stdout:
            if line.startswith('COMMIT '):
                _, commit, seconds = line.split()
                day = datetime.fromtimestamp(int(seconds), timezone.utc).date().toordinal()
                commits += 1
                if commits % 10000 == 0:
                    print(f'Independent Git commits {commits}; selected record versions {blobs}', flush=True)
            elif line.startswith(':'):
                fields, path = line.rstrip('\n').split('\t', 1)
                identifier = path.rsplit('/', 1)[-1].removesuffix('.json')
                if not path.startswith('cves/') or identifier not in selected:
                    continue
                status = fields.split()[-1]
                if status == 'D':
                    value, covered = None, None
                else:
                    blob = fields.split()[3]
                    batch.stdin.write((blob + '\n').encode())
                    batch.stdin.flush()
                    header = batch.stdout.readline().split()
                    if len(header) != 3 or header[1] != b'blob':
                        raise ValueError('Invalid independent blob')
                    raw = batch.stdout.read(int(header[2]))
                    if batch.stdout.read(1) != b'\n':
                        raise ValueError('Bad independent blob framing')
                    record = json.loads(raw)
                    if record['cveMetadata']['cveId'] != identifier:
                        raise ValueError('Raw identifier mismatch')
                    value, covered = projection(record)
                    blobs += 1
                values[identifier][day] = value
                presence[identifier][day] = covered
        batch.stdin.close()
        if batch.wait() or log.wait():
            raise ValueError('Independent Git read failed')
    return values, presence, commits, blobs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('release', 'clone', 'feeds', 'history', 'archive', 'primary', 'destination'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--month', default='2024-03')
    args = parser.parse_args()
    reader = SignalReader(args.release)
    selected = {str(cve): (column, int(reader.catalog['published'][column])) for column, cve in enumerate(reader.catalog['identifiers'])
                if datetime.fromordinal(int(reader.catalog['published'][column])).strftime('%Y-%m') == args.month}
    if not selected or not args.month.startswith('2024-'):
        raise ValueError('Choose a nonempty publication month of 2024')
    values, presence, commits, blobs = read_raw_git(args.clone, selected)
    actual = defaultdict(dict)
    inverse = {column: cve for cve, (column, _) in selected.items()}
    with (args.release / 'affected_products.jsonl').open() as handle:
        for line in handle:
            column, day, entries = json.loads(line)
            if column in inverse:
                actual[inverse[column]][day] = None if entries is None else sorted([[e['source'], e['provider'], e['affected']] for e in entries], key=lambda x: json.dumps(x, sort_keys=True))
    differences = []
    comparisons = 0
    for cve, (column, published) in selected.items():
        days = {published, *actual[cve], *[max(day, published) for day in values[cve]], *[published + n for n in (0, 7, 30, 90, 365)], reader.manifest['last_day']}
        expected = observed = None
        raw_days = iter(sorted(values[cve].items()))
        next_raw = next(raw_days, None)
        release_days = iter(sorted(actual[cve].items()))
        next_release = next(release_days, None)
        for day in sorted(days):
            if day > reader.manifest['last_day']:
                continue
            while next_raw is not None and next_raw[0] <= day:
                expected = next_raw[1]
                next_raw = next(raw_days, None)
            while next_release is not None and next_release[0] <= day:
                observed = next_release[1]
                next_release = next(release_days, None)
            comparisons += 1
            if expected != observed:
                differences.append([cve, day])
    totals = independent_coverage(reader, args.feeds, args.history, args.archive,
                                  publication_month=args.month, affected_histories=presence)
    with args.primary.open() as handle:
        primary = list(csv.DictReader(handle))
    count_differences = []
    rows = []
    for row in primary:
        if row['publication_month'] != args.month:
            continue
        horizon = row['horizon']
        rows.append([args.month, horizon, *[totals[horizon][f] for f in FIELDS]])
        for field in FIELDS:
            if int(row[field]) != totals[horizon][field]:
                count_differences.append([horizon, field, int(row[field]), totals[horizon][field]])
    if len(rows) != 6:
        raise ValueError('Expected all six independent horizons')
    write_csv(args.destination / 'independent_month.csv', ['publication_month', 'horizon', *FIELDS], rows)
    write_json(args.destination / 'independent_check.json', {'manifest_sha256': reader.digest, 'month': args.month, 'cves': len(selected), 'commits_read': commits,
        'record_versions_read': blobs, 'full_affected_state_comparisons': comparisons,
        'state_differences': differences, 'count_cells': len(rows) * len(FIELDS), 'count_differences': count_differences,
        'agreement': not differences and not count_differences})
    if differences or count_differences:
        raise ValueError('Independent month check disagrees')
    print(f'Independent audit agrees: {comparisons} full states and {len(rows) * len(FIELDS)} count cells.', flush=True)


if __name__ == '__main__':
    main()
