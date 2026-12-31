"""Snapshot fidelity, dated coverage, KEV and source-name agreement for schema 5."""
import argparse
from collections import Counter, defaultdict
from datetime import date
import csv
import json
from pathlib import Path
import re
import sqlite3
import tarfile

from experiments.check_products import audit_coverage, point_groups
from vulnasof.asof.product_reconstruction import value_on
from vulnasof.labels.store import read_labels
from vulnasof.signals.files import sha256_file, write_csv, write_json
from vulnasof.signals.reader import SignalReader
from vulnasof.sources.cve_products import normalize_product_name, verify_cve_archive
from vulnasof.sources.cve_record_history import BoundedHistory, affected_value, encoded
from vulnasof.sources.affected_products import has_affected
from vulnasof.sources.product_history import has_cpe

FIELDS = ['eligible', 'nvd', 'affected', 'either', 'nvd_unknown', 'affected_unknown', 'either_unknown']


def add_coverage(totals, nvd, affected):
    totals['eligible'] += 1
    totals['nvd'] += bool(nvd)
    totals['affected'] += bool(affected)
    totals['either'] += bool(nvd or affected)
    totals['nvd_unknown'] += nvd is None
    totals['affected_unknown'] += affected is None
    totals['either_unknown'] += not (nvd or affected) and (nvd is None or affected is None)


def snapshot_check(connection, archive_path, destination):
    """Every record in both universes, including non-catalogue and rejected CVEs."""
    seen = set()
    differences = []
    with tarfile.open(archive_path, 'r|gz') as archive:
        for member in archive:
            filename = member.name.rsplit('/', 1)[-1]
            if not member.isfile() or '/cves/' not in member.name or not re.fullmatch(r'CVE-\d{4}-\d+\.json', filename):
                continue
            with archive.extractfile(member) as handle:
                record = json.load(handle)
            identifier = record['cveMetadata']['cveId']
            if identifier + '.json' != filename or identifier in seen:
                raise ValueError('Snapshot identifier/uniqueness failure')
            seen.add(identifier)
            row = connection.execute('SELECT value,present FROM records WHERE cve=?', (identifier,)).fetchone()
            if row is None or row[1] != 1 or row[0] != encoded(affected_value(record)):
                differences.append(identifier)
    extra = [cve for cve, in connection.execute('SELECT cve FROM records WHERE present=1') if cve not in seen]
    summary = {'snapshot_records': len(seen), 'history_terminal_records': connection.execute('SELECT count(*) FROM records WHERE present=1').fetchone()[0],
               'differing_records': len(differences), 'history_only_records': len(extra), 'differences': differences, 'history_only': extra,
               'agreement': not differences and not extra, 'archive_sha256': sha256_file(archive_path)}
    write_json(destination / 'snapshot_check.json', summary)
    if not summary['agreement']:
        raise ValueError('Bound history differs from snapshot')
    return summary


def named_pairs(value, affected=False, *, vulnerable_only=False):
    pairs = set()
    if affected:
        for entry in value or []:
            fields = entry['affected']
            if not (fields.get('defaultStatus') == 'affected' or any(v.get('status') == 'affected' for v in fields.get('versions', []))):
                continue
            pairs.add((normalize_product_name(fields.get('vendor', ''), vendor=True),
                       normalize_product_name(fields.get('product', fields.get('packageName', '')))))
    else:
        pending = list(value or [])
        while pending:
            node = pending.pop()
            pending.extend(node['children'])
            for match in node['matches']:
                if vulnerable_only and not match['vulnerable']:
                    continue
                _, vendor, product = match['product']
                # CPE escaped punctuation is a literal for this name-only comparison.
                pairs.add((normalize_product_name(re.sub(r'\\(.)', r'\1', vendor), vendor=True),
                           normalize_product_name(re.sub(r'\\(.)', r'\1', product))))
    return {pair for pair in pairs if all(name and name not in ('*', '?', 'tbd') for name in pair)}


def dated_checks(reader, destination, month):
    monthly = defaultdict(Counter)
    agreement = defaultdict(Counter)
    kev = defaultdict(Counter)
    labels = read_labels(reader.directory)
    cutoff = reader.manifest['last_day']
    for (column, configurations), (other, affected) in zip(point_groups(reader.directory / 'configurations.jsonl'), point_groups(reader.directory / 'affected_products.jsonl'), strict=True):
        if column != other:
            raise ValueError('Product columns disagree')
        published = int(reader.catalog['published'][column])
        cohort = date.fromordinal(published).isoformat()
        year = cohort[:4]
        for horizon in (0, 7, 30, 90, 365, 'final'):
            day = cutoff if horizon == 'final' else published + horizon
            if day > cutoff:
                continue
            visible = reader._visible(column, day)
            nvd_value = value_on(configurations, day) if visible else []
            affected_value_at_day = value_on(affected, day) if visible else []
            nvd = None if nvd_value is None else has_cpe(nvd_value)
            cna = None if affected_value_at_day is None else has_affected(affected_value_at_day)
            if cohort.startswith(month):
                add_coverage(monthly[str(horizon)], nvd, cna)
            totals = agreement[(year, str(horizon))]
            totals['eligible'] += 1
            totals['source_unknown'] += nvd is None or cna is None
            pairs_nvd, pairs_cna = named_pairs(nvd_value), named_pairs(affected_value_at_day, True)
            if pairs_nvd and pairs_cna:
                totals['both_named_pairs'] += 1
                totals['any_vendor_product_agreement'] += bool(pairs_nvd & pairs_cna)
                totals['identical_pair_sets'] += pairs_nvd == pairs_cna
        if labels['kev'][column] > 0 and published >= reader.manifest['first_day']:
            for moment, day in [('publication', published), ('evidence', int(labels['evidence_all'][column])), ('kev_listing', int(labels['kev'][column]))]:
                totals = kev[(year, moment)]
                if day <= 0:
                    totals['missing_label'] += 1
                elif day > cutoff:
                    totals['outside_horizon'] += 1
                else:
                    visible = reader._visible(column, day)
                    nvd_value = value_on(configurations, day) if visible else []
                    cna_value = value_on(affected, day) if visible else []
                    add_coverage(totals, None if nvd_value is None else has_cpe(nvd_value), None if cna_value is None else has_affected(cna_value))
                    totals['before_publication'] += day < published
    write_csv(destination / 'coverage_month.csv', ['publication_month', 'horizon', *FIELDS], [[month, h, *[monthly[h][f] for f in FIELDS]] for h in ('0', '7', '30', '90', '365', 'final')])
    agreement_fields = ['eligible', 'source_unknown', 'both_named_pairs', 'any_vendor_product_agreement', 'identical_pair_sets']
    rows = []
    for (year, horizon), totals in sorted(agreement.items()):
        denominator = totals['both_named_pairs']
        rows.append([year, horizon, *[totals[f] for f in agreement_fields], totals['any_vendor_product_agreement'] / denominator if denominator else ''])
    write_csv(destination / 'source_agreement.csv', ['publication_year', 'horizon', *agreement_fields, 'agreement_share'], rows)
    kev_fields = [*FIELDS, 'before_publication', 'outside_horizon', 'missing_label']
    write_csv(destination / 'kev_coverage.csv', ['publication_year', 'moment', *kev_fields], [[year, moment, *[totals[f] for f in kev_fields]] for (year, moment), totals in sorted(kev.items())])



def expand_coverage(path):
    """Keep the three states explicit, including shares and known denominators."""
    with path.open() as handle:
        source = csv.DictReader(handle)
        fields = list(source.fieldnames)
        rows = list(source)
    extra = []
    for name in ('nvd', 'affected', 'either'):
        extra += [name + '_absent', name + '_present_share', name + '_unknown_share', name + '_absent_share', name + '_present_among_known_share']
    for row in rows:
        eligible = int(row['eligible'])
        for name in ('nvd', 'affected', 'either'):
            present, unknown = int(row[name]), int(row[name + '_unknown'])
            absent = eligible - present - unknown
            if absent < 0:
                raise ValueError('Invalid three-state coverage partition')
            row[name + '_absent'] = absent
            row[name + '_present_share'] = present / eligible if eligible else ''
            row[name + '_unknown_share'] = unknown / eligible if eligible else ''
            row[name + '_absent_share'] = absent / eligible if eligible else ''
            row[name + '_present_among_known_share'] = present / (eligible - unknown) if eligible > unknown else ''
    write_csv(path, fields + extra, [[row[field] for field in fields + extra] for row in rows])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--parent', type=Path, required=True)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--archive-provenance', type=Path, required=True)
    parser.add_argument('--month', default='2024-03')
    args = parser.parse_args()
    reader = SignalReader(args.directory / 'release')
    source = reader.manifest['affected_history']
    if source['clone_head'] != source['bound_commit']:
        try:
            BoundedHistory(Path(source['clone_path']), source['clone_head'])
        except ValueError as error:
            refusal = {'requested_commit': source['clone_head'], 'refused': True, 'reason': str(error), 'contents_read': False}
        else:
            raise ValueError('Post-bound clone HEAD was unexpectedly accepted')
        write_json(args.directory / 'bound_refusal.json', refusal)
    parent = SignalReader(args.parent, reader.manifest['affected_history']['parent_manifest_sha256'])
    preservation = {}
    for name, digest in parent.manifest['files'].items():
        if name != 'affected_products.jsonl':
            if sha256_file(reader.directory / name) != digest:
                raise ValueError('Inherited file changed: ' + name)
            preservation[name] = digest
    write_json(args.directory / 'inherited_files.json', preservation)
    archive_source = verify_cve_archive(args.archive, args.archive_provenance, reader.manifest['affected_history']['selected_commit'])
    with sqlite3.connect(args.directory / 'affected_history.sqlite') as connection:
        snapshot = snapshot_check(connection, args.archive, args.directory)
    coverage = audit_coverage(reader, args.directory)
    stage1_coverage = args.parent.parent / 'coverage.csv'
    nvd_identical = None
    if stage1_coverage.exists():
        with stage1_coverage.open() as handle:
            old_rows = list(csv.DictReader(handle))
        with (args.directory / 'coverage.csv').open() as handle:
            new_rows = list(csv.DictReader(handle))
        keys = ['publication_year', 'horizon', 'eligible', 'nvd', 'nvd_unknown']
        nvd_identical = [[row[k] for k in keys] for row in old_rows] == [[row[k] for k in keys] for row in new_rows]
        if not nvd_identical:
            raise ValueError('NVD coverage changed from stage 1')
    dated_checks(reader, args.directory, args.month)
    for name in ('coverage.csv', 'coverage_month.csv', 'kev_coverage.csv'):
        expand_coverage(args.directory / name)
    write_json(args.directory / 'checks_summary.json', dict(coverage, manifest_sha256=reader.digest,
        unchanged_parent_files=len(preservation), nvd_coverage_identical=nvd_identical, snapshot=snapshot, archive_source=archive_source,
        coverage_unknowns='Separate numerator; known absent = eligible - present - unknown',
        independent_check='Run experiments.independent_affected_check separately'))
    print('Snapshot, coverage, KEV, source agreement and byte preservation checks complete.', flush=True)


if __name__ == '__main__':
    main()
