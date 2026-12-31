"""Replace affected products with bounded CVE Program history (schema 5)."""
import argparse
from collections import Counter, defaultdict
from datetime import date
import json
from pathlib import Path
import shutil
import sqlite3

from vulnasof.signals.files import sha256_file, write_csv, write_json
from vulnasof.signals.reader import SignalReader
from vulnasof.sources.cve_record_history import BOUND, BoundedHistory, first_rule, index_history, release_points


def build_release(reader, destination, connection, source):
    destination.mkdir(parents=True, exist_ok=False)
    for name in reader.manifest['files']:
        if name != 'affected_products.jsonl':
            shutil.copyfile(reader.directory / name, destination / name)
    counts = defaultdict(Counter)
    with (destination / 'affected_products.jsonl').open('w') as output, (destination / 'affected_history_rules.jsonl').open('w') as rules:
        for column, identifier in enumerate(reader.catalog['identifiers']):
            published = int(reader.catalog['published'][column])
            row = connection.execute('SELECT first_day,publication,first_commit FROM records WHERE cve=?', (str(identifier),)).fetchone()
            rule = 'record_missing' if row is None else first_rule(row[0], row[1])
            counts[date.fromordinal(published).year][rule] += 1
            rules.write(json.dumps([column, rule, *row] if row else [column, rule, None, None, None]) + '\n')
            for day, value in release_points(connection, str(identifier), published, reader.manifest['last_day']):
                output.write(json.dumps([column, day, value], separators=(',', ':')) + '\n')
    write_json(destination / 'affected_history_sources.json', source)
    manifest = dict(reader.manifest, files=dict(reader.manifest['files']), schema_version=5)
    manifest['affected_history'] = dict(source, parent_manifest_sha256=reader.digest,
        effective_time='UTC commit day; day-close state, assumed first public availability',
        first_version='No backdating. Unknown before first commit, including imports >7 days after CVE Program publication.',
        inherited_product_trust='Affected columns in product_trust.jsonl and opaque notice rules are superseded by affected_history_rules.jsonl; NVD columns unchanged.')
    for name in ('affected_products.jsonl', 'affected_history_rules.jsonl', 'affected_history_sources.json'):
        manifest['files'][name] = sha256_file(destination / name)
    write_json(destination / 'manifest.json', manifest)
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--parent', type=Path, required=True)
    parser.add_argument('--parent-digest', required=True)
    parser.add_argument('--clone', type=Path, required=True)
    parser.add_argument('--commit', default=BOUND)
    parser.add_argument('--destination', type=Path, required=True)
    args = parser.parse_args()
    history = BoundedHistory(args.clone, args.commit)
    reader = SignalReader(args.parent, args.parent_digest)
    args.destination.mkdir(parents=True, exist_ok=True)
    database = args.destination / 'affected_history.sqlite'
    if database.exists():
        raise ValueError('History database already exists')
    with sqlite3.connect(database) as connection:
        source = index_history(connection, history)
        write_json(args.destination / 'history_summary.json', source)
        counts = build_release(reader, args.destination / 'release', connection, source)
        history_counts = defaultdict(Counter)
        for first, publication in connection.execute('SELECT first_day,publication FROM records'):
            year = str(date.fromordinal(publication).year) if publication is not None else 'unknown'
            history_counts[year][first_rule(first, publication)] += 1
        fields = ['within_7_days', 'late_import_unknown_before_first', 'committed_before_publication', 'publication_missing', 'record_missing']
        write_csv(args.destination / 'rule_counts.csv', ['publication_year', 'total', *fields],
                  [[year, sum(totals.values()), *[totals[field] for field in fields]] for year, totals in sorted(counts.items())])
        write_csv(args.destination / 'history_rule_counts.csv', ['publication_year', 'total', *fields],
                  [[year, sum(totals.values()), *[totals[field] for field in fields]] for year, totals in sorted(history_counts.items())])
    print('Manifest SHA-256: ' + sha256_file(args.destination / 'release/manifest.json'), flush=True)


if __name__ == '__main__':
    main()
