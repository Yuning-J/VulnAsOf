"""Audit dated identifier fields for the first kit, without loading truth or replies."""
import argparse
from collections import Counter, defaultdict
from datetime import date
import json
from pathlib import Path

from experiments.decision_chain_inputs import verify_file
from experiments.extraction.run_extraction import iter_jsonl
from experiments.matching_inputs import PIN, read_records
from experiments.stage3_paired_evaluation import KIT, RELEASE, STAGE2, read_json
from vulnasof.matching.identifier_candidates import package_urls
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.sources.cve_record_history import BOUND, BoundedHistory

AFFECTED_FIELDS = ('cpes', 'packageName', 'collectionURL', 'purl-like')
APPLICABILITY_FIELDS = ('cpeApplicability',)


def available_field_days(first_days, day_zero, publication_days, fields):
    summaries = {}
    for field in fields:
        dated = first_days[field]
        first_on_or_before = 0
        first_after = 0
        for cve, day in dated.items():
            if day <= publication_days[cve]:
                first_on_or_before += 1
            else:
                first_after += 1
        summaries[field] = {
            'at_publication_day_close': day_zero[field],
            'first_dated_at_or_before_publication': first_on_or_before,
            'first_dated_after_publication': first_after,
            'never_dated': len(publication_days) - len(dated),
            'earliest_dated': date.fromordinal(min(dated.values())).isoformat() if dated else None,
            'latest_first_dated': date.fromordinal(max(dated.values())).isoformat() if dated else None,
        }
    return summaries


def visible_at_publication(record):
    day = record.published
    if record.rejected and day >= record.rejected:
        return False
    return not any(retired <= day < resumed for retired, resumed in record.pauses)


def project_affected(entries):
    projected = []
    fields = set()
    for entry in entries or ():
        affected = entry['affected']
        kept = {}
        for field in AFFECTED_FIELDS[:3]:
            if affected.get(field):
                fields.add(field)
                kept[field] = affected[field]
        for field, value in affected.items():
            if any(package_urls({field: value})):
                fields.add('purl-like')
                kept[field] = value
        if kept:
            if 'vendor' in affected:
                kept['vendor'] = affected['vendor']
            projected.append({'affected': kept})
    return projected, fields


def audit_affected(path, records_by_column, publication_days):
    first_days = defaultdict(dict)
    day_zero = Counter()
    points = {}
    fields_at_publication = {}
    with path.open() as handle:
        for line in handle:
            # The column is the fixed first element of the compact JSONL.
            column = int(line[1:line.index(',')])
            record = records_by_column.get(column)
            if record is None:
                continue
            _, day, entries = json.loads(line)
            cve = record.identifier
            projected, fields = project_affected(entries)
            for field in fields:
                first_days[field].setdefault(cve, day)
            if day <= record.published and visible_at_publication(record):
                points[cve] = (day, projected)
                fields_at_publication[cve] = fields
    for fields in fields_at_publication.values():
        day_zero.update(fields)
    return points, available_field_days(first_days, day_zero, publication_days, AFFECTED_FIELDS)


def applicability(record):
    containers = record.get('containers', {})
    nodes = list(containers.get('cna', {}).get('cpeApplicability', ()))
    for container in containers.get('adp', ()):
        nodes.extend(container.get('cpeApplicability', ()))
    return nodes


def audit_applicability(history, records_by_cve, publication_days, cutoff):
    first_dates = {}
    points = {}
    changes_read = 0
    with history.blobs() as read:
        for _, day, cve, blob in history.changes():
            record = records_by_cve.get(cve)
            if record is None or day > cutoff:
                continue
            can_update_publication = day <= record.published and visible_at_publication(record)
            if not can_update_publication and cve in first_dates:
                continue
            raw = read(blob) if blob else None
            if raw and raw['cveMetadata']['cveId'] != cve:
                raise ValueError(f'Unexpected CVE in history for {cve}')
            nodes = applicability(raw) if raw else []
            changes_read += 1
            if nodes:
                first_dates.setdefault(cve, day)
            if can_update_publication:
                points[cve] = (day, nodes)
            if changes_read % 25000 == 0:
                print(f'Bounded kit record versions read: {changes_read}', flush=True)
    present = sum(bool(nodes) for _, nodes in points.values())
    print(f'Bounded kit record versions read: {changes_read}', flush=True)
    return points, available_field_days({'cpeApplicability': first_dates},
        {'cpeApplicability': present}, publication_days, APPLICABILITY_FIELDS), changes_read


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, required=True)
    arguments = parser.parse_args()
    kit_manifest = read_json(KIT / 'manifest.json')
    inputs_path = KIT / 'inputs.jsonl.gz'
    inputs_digest = verify_file(inputs_path, kit_manifest['files'][inputs_path.name]['sha256'])
    wanted = set()
    for row in iter_jsonl(inputs_path):
        if row['cve_id'] in wanted:
            raise ValueError(f"Duplicate kit CVE: {row['cve_id']}")
        wanted.add(row['cve_id'])
    records_by_column = {}
    records_by_cve = {}
    publication_days = {}
    for record in read_records(STAGE2 / 'records.jsonl'):
        if record.identifier in wanted:
            records_by_column[record.column] = record
            records_by_cve[record.identifier] = record
            publication_days[record.identifier] = record.published
    if wanted != records_by_cve.keys() or len(wanted) != kit_manifest['counts']['records']:
        raise ValueError('Catalogue and first-kit CVEs differ')
    verify_file(RELEASE / 'manifest.json', PIN)
    release_manifest = read_json(RELEASE / 'manifest.json')
    affected_path = RELEASE / 'affected_products.jsonl'
    affected_digest = verify_file(affected_path, release_manifest['files'][affected_path.name])
    source_path = RELEASE / 'affected_history_sources.json'
    verify_file(source_path, release_manifest['files'][source_path.name])
    source = read_json(source_path)
    if source['selected_commit'] != BOUND or source['bound_commit'] != BOUND:
        raise ValueError('The release and bounded CVE history differ')
    print('Reading release affected points', flush=True)
    affected, affected_fields = audit_affected(affected_path, records_by_column, publication_days)
    print('Reading bounded CNA/ADP cpeApplicability history', flush=True)
    history = BoundedHistory(Path(source['clone_path']), source['selected_commit'])
    applicable, raw_fields, versions = audit_applicability(history, records_by_cve, publication_days,
        release_manifest['last_day'])
    arguments.destination.mkdir(parents=True, exist_ok=True)
    history_path = arguments.destination / 'identifier_publication_states.jsonl'
    with history_path.open('w') as handle:
        for cve in sorted(wanted):
            affected_point = affected.get(cve)
            applicable_point = applicable.get(cve)
            if (affected_point and affected_point[1]) or (applicable_point and applicable_point[1]):
                row = {'cve': cve, 'affected': [affected_point] if affected_point else [],
                       'applicability': [applicable_point] if applicable_point else []}
                handle.write(json.dumps(row, ensure_ascii=False, separators=(',', ':')) + '\n')
    write_json(arguments.destination / 'field_availability.json', {
        'kit_records': len(wanted), 'kit_inputs_sha256': inputs_digest, 'release_manifest_sha256': PIN,
        'affected_history_sha256': affected_digest, 'raw_history_bound': BOUND,
        'raw_kit_versions_read': versions, 'affected_fields': affected_fields,
        'container_fields': raw_fields, 'publication_states_sha256': sha256_file(history_path),
        'effective_days': 'UTC commit day, clipped to NVD publication at schema-5 release entry; no backdating.',
    })


if __name__ == '__main__':
    main()
