"""Build schema-6 evidence labels from pinned local history and CVRF documents."""
import argparse
from collections import Counter
from datetime import date
import json
from pathlib import Path
import shutil

import numpy as np

from experiments.matching_inputs import PIN
from vulnasof.labels.extension import SOURCES, extend_labels
from vulnasof.labels.store import read_labels
from vulnasof.signals.files import sha256_file, verify_release, write_json
from vulnasof.sources.adp_evidence import collect_first_signals, write_signals
from vulnasof.sources.cve_record_history import BoundedHistory
from vulnasof.sources.evidence import read_patch_dates, read_reports
from vulnasof.sources.msrc import read_msrc


def initial_source_dates(parent, cutoff):
    raw_sources = json.loads((parent / 'raw_sources.json').read_text())
    dates = {'inthewild': {}, 'project_zero': {}}
    provenance = {}
    for source, suffix in (('inthewild', '/inthewild.db'), ('project_zero', '/project_zero_itw.csv')):
        path = Path(next(name for name in raw_sources if name.endswith(suffix)))
        if sha256_file(path) != raw_sources[str(path)]:
            raise ValueError('Existing evidence source digest mismatch')
        reports, exclusions = read_reports(path, cutoff) if source == 'inthewild' else read_patch_dates(path, cutoff)
        for cve, day, attribution in reports:
            dates[source][cve] = min(day, dates[source].get(cve, day))
        provenance[source] = {'path': str(path), 'sha256': raw_sources[str(path)],
                              'unique_cves': len(dates[source]), 'excluded': len(exclusions),
                              'cutoff': date.fromordinal(cutoff).isoformat()}
    return dates, provenance


def build_release(parent, destination, labels, source_metadata):
    manifest, parent_digest = verify_release(parent)
    destination.mkdir(parents=True, exist_ok=False)
    inherited = {}
    for name, checksum in manifest['files'].items():
        if name != 'labels.npz':
            shutil.copyfile(parent / name, destination / name)
            inherited[name] = checksum
    np.savez_compressed(destination / 'labels.npz', **labels)
    with np.load(parent / 'catalog.npz', allow_pickle=False) as catalog:
        identifiers = catalog['identifiers']
    with (destination / 'extended_labels.jsonl').open('w') as handle:
        for column, identifier in enumerate(identifiers):
            row = {'cve': str(identifier)}
            for field in ('kev', 'evidence_all', *SOURCES, 'adp_poc_or_active',
                          'extended_non_kev', 'extended_evidence_all'):
                day = int(labels[field][column])
                row[field] = date.fromordinal(day).isoformat() if day else None
            for field in ('extended_non_kev_sources', 'extended_evidence_sources'):
                row[field] = str(labels[field][column]).split(';') if labels[field][column] else []
            row['msrc_dating_rule'] = str(labels['msrc_dating_rule'][column]) or None
            handle.write(json.dumps(row, separators=(',', ':')) + '\n')
    write_json(destination / 'evidence_sources.json', source_metadata)
    manifest = dict(manifest, schema_version=6, files=dict(manifest['files']))
    manifest['evidence_extension'] = {'parent_manifest_sha256': parent_digest,
        'legacy_columns': 'All original labels.npz arrays retained byte-for-byte as arrays.',
        'active_evidence_sources': list(SOURCES),
        'poc': 'adp_poc_or_active is separate and never counts as observed exploitation.',
        'earliest': 'Minimum positive source date; all ties retained in source order. KEV participates only in extended_evidence_all.',
        'gating': 'Source dates after last_day and terminally rejected CVEs excluded, matching inherited label convention.',
        'decision_view': 'Unchanged; labels are evaluation-only.'}
    for name in ('labels.npz', 'extended_labels.jsonl', 'evidence_sources.json'):
        manifest['files'][name] = sha256_file(destination / name)
    write_json(destination / 'manifest.json', manifest)
    verify_release(destination)
    for name, checksum in inherited.items():
        if sha256_file(destination / name) != checksum:
            raise ValueError('Inherited release file changed: ' + name)
    return inherited


def compare_ssvc(parent, identifiers, signals, destination):
    existing = {'active': {}, 'poc_or_active': {}}
    with (parent / 'ssvc_facts.jsonl').open() as handle:
        for line in handle:
            column, day, points = json.loads(line)
            cve = str(identifiers[column])
            value = points.get('exploitation')
            for field, qualifies in (('active', value == 'active'), ('poc_or_active', value in ('poc', 'active'))):
                if qualifies:
                    existing[field][cve] = min(day, existing[field].get(cve, day))
    comparison = {}
    differences = []
    for field, observations in existing.items():
        counts = Counter()
        deltas = []
        for cve in identifiers:
            cve = str(cve)
            timestamp_day = observations.get(cve)
            committed = signals.get(cve, {}).get(field, {}).get('day')
            counts['existing_dated'] += timestamp_day is not None
            counts['committed'] += committed is not None
            if timestamp_day and committed:
                counts['paired'] += 1
                counts['equal'] += timestamp_day == committed
                deltas.append(committed - timestamp_day)
            if timestamp_day != committed:
                differences.append({'cve': cve, 'signal': field, 'existing_ssvc_day': timestamp_day,
                                    'first_commit_day': committed})
        comparison[field] = dict(counts)
        if deltas:
            comparison[field]['commit_minus_assessment_days'] = np.quantile(deltas, [0, .25, .5, .75, 1]).tolist()
    write_json(destination / 'existing_ssvc_comparison.json', comparison)
    write_json(destination / 'existing_ssvc_differences.json', differences)
    return comparison


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reuse-adp', action='store_true')
    arguments = parser.parse_args()
    destination = Path('results/evidence')
    destination.mkdir(exist_ok=True)
    parent = Path('results/stage1b/release')
    manifest, digest = verify_release(parent, PIN)
    cutoff = manifest['last_day']
    legacy = read_labels(parent)
    with np.load(parent / 'catalog.npz', allow_pickle=False) as catalog:
        identifiers = catalog['identifiers']
    source_dates, provenance = initial_source_dates(parent, int(legacy['evidence_all'].max()))
    clone = Path('inputs/raw/cve_list_v5/cvelistV5-history.git')
    history = BoundedHistory(clone)
    if arguments.reuse_adp:
        signals = json.loads((destination / 'adp_first_signals.json').read_text())
        summary = json.loads((destination / 'adp_history_summary.json').read_text())
        if summary['bound_commit'] != history.bound or summary['cutoff'] != date.fromordinal(cutoff).isoformat():
            raise ValueError('ADP cache has different bound or cutoff')
        if summary['cache_sha256'] != sha256_file(destination / 'adp_first_signals.json'):
            raise ValueError('ADP cache digest mismatch')
    else:
        signals, summary = collect_first_signals(history, cutoff)
        write_signals(destination, signals, summary)
    provenance['adp'] = dict(summary, cache_sha256=sha256_file(destination / 'adp_first_signals.json'))
    compare_ssvc(parent, identifiers, signals, destination)
    source_dates['adp_active'] = {}
    source_dates['adp_poc_or_active'] = {}
    for cve, signal in signals.items():
        for field, source in (('active', 'adp_active'), ('poc_or_active', 'adp_poc_or_active')):
            if field in signal:
                source_dates[source][cve] = signal[field]['day']
    observations, provenance['msrc'] = read_msrc(Path('inputs/raw/msrc_cvrf'))
    write_json(destination / 'msrc_observations.json', observations)
    review = []
    source_dates['msrc'] = {}
    msrc_rules = {}
    for observation in observations:
        msrc_rules.setdefault(observation['cve'], observation['rule'])
        if observation['review'] or observation['rule'] == 'unresolved_status_change':
            review.append(observation)
        if observation['day']:
            cve, day = observation['cve'], observation['day']
            if day < source_dates['msrc'].get(cve, day + 1):
                msrc_rules[cve] = observation['rule']
            source_dates['msrc'][cve] = min(day, source_dates['msrc'].get(cve, day))
    write_json(destination / 'msrc_revision_review.json', review)
    rejections = np.load(parent / 'rejections.npy', allow_pickle=False)
    labels = extend_labels(identifiers, legacy, rejections, source_dates, cutoff, msrc_rules=msrc_rules)
    inherited = build_release(parent, destination / 'release', labels, provenance)
    write_json(destination / 'inherited_files.json', inherited)
    counts = {}
    for name, values in labels.items():
        if values.dtype.kind == 'i':
            counts[name] = int(np.count_nonzero(values))
    write_json(destination / 'label_counts.json', counts)
    write_json(destination / 'build_summary.json', {'parent_manifest_sha256': digest,
        'manifest_sha256': sha256_file(destination / 'release/manifest.json'),
        'catalogue': len(identifiers), 'inherited_files_identical': len(inherited), 'label_counts': counts})
    print(counts, flush=True)


if __name__ == '__main__':
    main()
