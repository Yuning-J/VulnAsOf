"""Offline dated feature export and yearly attacker-preference estimation."""
import argparse
from collections import defaultdict
from datetime import date
import json
from pathlib import Path

import numpy as np

from experiments.matching_inputs import PIN, load_dictionary
from experiments.stage2_matching import build_inventories
from vulnasof.labels.store import read_labels
from vulnasof.matching.cna_normalised import CnaNormalised
from vulnasof.matching.either import Either
from vulnasof.matching.nvd_cpe import NvdCpe
from vulnasof.preferences.features import CWE_GROUPS, feature_names
from vulnasof.preferences.fitting import fit_logistic, metrics, predict_linear
from vulnasof.preferences.history import export_features, read_histories, vendor_counts
from vulnasof.preferences.samples import label, sample_indices
from vulnasof.signals.files import sha256_file, verify_release, write_json


def load_catalog(release):
    catalog = {}
    with np.load(release / 'catalog.npz', allow_pickle=False) as archive:
        for name in archive.files:
            catalog[name] = archive[name]
    return catalog


def build_feature_export(release, stage2, destination, inventory_path):
    manifest, digest = verify_release(release, PIN)
    catalog = load_catalog(release)
    rejections = np.load(release / 'rejections.npy', allow_pickle=False)
    pauses = defaultdict(list)
    for cve, retired, resumed in manifest['snapshot'].get('rejection_pauses', ()):
        column = int(np.searchsorted(catalog['identifiers'], cve))
        pauses[column].append((retired, resumed))
    checksums = json.loads((stage2 / 'cache_checksums.json').read_text())
    dictionary_path = stage2 / 'dictionary.jsonl'
    if checksums['release_manifest_sha256'] != digest or sha256_file(dictionary_path) != checksums['files'][dictionary_path.name]:
        raise ValueError('Stage-2 dictionary provenance mismatch')
    dictionary = load_dictionary(dictionary_path)
    inventories = build_inventories(inventory_path, dictionary, destination)
    threshold = json.loads((stage2 / 'threshold.json').read_text())['threshold']
    matcher = Either(NvdCpe(), CnaNormalised(dictionary, threshold))
    first_day, last_day = manifest['first_day'], manifest['last_day']
    histories = read_histories(release, catalog, rejections, pauses, matcher, dictionary,
                               frozenset(inventories['perimeter_devices']), first_day, last_day)
    counts = vendor_counts(histories, first_day, last_day)
    print('Vendor histories', len(counts), flush=True)
    vectors, total = export_features(histories, counts, first_day, last_day, destination / 'dated_features.jsonl.gz')
    np.save(destination / 'publication_vectors.npy', vectors, allow_pickle=False)
    files = {}
    for name in ('dated_features.jsonl.gz', 'index.json.gz'):
        files[name] = sha256_file(destination / name)
    sources = {}
    for name in ('dictionary.jsonl', 'dictionary_provenance.json', 'threshold.json'):
        sources[str(stage2 / name)] = sha256_file(stage2 / name)
    write_json(destination / 'manifest.json', {
        'schema': 1, 'provider': 'Yuning-J/VulnAsOf', 'release_manifest_sha256': digest,
        'first_day': date.fromordinal(first_day).isoformat(), 'last_day': date.fromordinal(last_day).isoformat(),
        'features': feature_names(), 'row_format': ['cve', 'day (ISO UTC day close)', 'vector (null = missing)'],
        'order': 'CVE lexical, day ascending; one indexed gzip member per CVE',
        'cves': len(histories), 'change_points': total, 'files': files,
        'publication_vectors_sha256': sha256_file(destination / 'publication_vectors.npy'),
        'verified_release_files': manifest['files'], 'product_sources': sources,
        'inventory_source_sha256': sha256_file(inventory_path),
        'perimeter_products': sorted(inventories['perimeter_devices']), 'matching_threshold': threshold,
        'cwe_mapping': CWE_GROUPS,
        'vendor_activity': 'log1p(max over matched vendors of distinct CVEs published in [t-365,t), matched to that vendor on t)',
        'exploit_code': 'omitted: release has no separately dated code-availability source distinct from exploitation labels'})
    return catalog, vectors, manifest


def fit_years(catalog, vectors, labels, release_manifest, horizon, destination, *, release_digest=PIN, label_variant='legacy'):
    first_day, last_day = release_manifest['first_day'], release_manifest['last_day']
    publications = catalog['published']
    document = {'schema': 1, 'provider': 'Yuning-J/VulnAsOf', 'source_commit': '',
                'source_commit_note': 'Commit of the code that produced these fits from the release named by release_manifest_sha256.',
                'release_manifest_sha256': sha256_file(destination / 'release_manifest.json'),
                'dated_features_manifest_sha256': sha256_file(destination / 'manifest.json'),
                'features': feature_names(), 'label_horizon_days': horizon,
                'label_definition': 'KEV or earliest public exploitation evidence no later than publication+horizon, inclusive; prepublication evidence positive',
                'years': []}
    if document['release_manifest_sha256'] != release_digest:
        raise ValueError('Copied release manifest differs')
    evidence_column = 'evidence_all'
    if label_variant != 'legacy':
        document['label_variant'] = label_variant
        if label_variant == 'kev':
            document['label_definition'] = 'KEV listing no later than publication+horizon, inclusive; prepublication listing positive'
        elif label_variant == 'extended':
            evidence_column = 'extended_evidence_all'
            document['label_definition'] = 'KEV or extended public exploitation evidence no later than publication+horizon, inclusive; prepublication evidence positive; PoC alone excluded'
        else:
            raise ValueError('Unknown preference label variant')
    predictions = []
    for year in range(2021, 2026):
        entry = {'year': year}
        for role in ('current', 'prior'):
            indices = sample_indices(publications, first_day, last_day, year, horizon, prior=role == 'prior')
            if not len(indices):
                entry[role] = None
                entry[role + '_reason'] = 'No publication-day features and completed follow-up before the evaluation year; dated view starts 2021-04-14.'
                continue
            observed_through = date(year, 1, 1).toordinal() if role == 'prior' else last_day
            outcomes = []
            visibility = []
            for column in indices:
                evidence = 0 if label_variant == 'kev' else int(labels[evidence_column][column])
                outcome, visible = label(int(publications[column]), int(labels['kev'][column]), evidence, horizon, observed_through)
                outcomes.append(outcome)
                visibility.append(visible)
            outcomes = np.asarray(outcomes)
            if not 0 < outcomes.sum() < len(outcomes):
                raise ValueError('Logistic fit needs both label classes')
            fit = fit_logistic(vectors[indices], outcomes, publications[indices], np.asarray(visibility))
            fit['last_followup'] = date.fromordinal(int(publications[indices].max()) + horizon).isoformat()
            fit['label_observation_cutoff'] = date.fromordinal(observed_through).isoformat()
            entry[role] = fit
            print(horizon, year, role, fit['sample_size'], fit['positives'], flush=True)
            if role == 'current':
                current_indices, current_outcomes = indices, outcomes
        document['years'].append(entry)
        if entry['prior'] is not None:
            prevalence = entry['prior']['positives'] / entry['prior']['sample_size']
            oracle_prevalence = entry['current']['positives'] / entry['current']['sample_size']
            comparison = {'year': year, 'sample_size': len(current_indices), 'positives': int(current_outcomes.sum())}
            for name, linear in (
                ('prior', predict_linear(vectors[current_indices], entry['prior'])),
                ('current', predict_linear(vectors[current_indices], entry['current'])),
                ('constant_prior', np.full(len(current_indices), np.log(prevalence / (1 - prevalence)))),
                ('constant_current', np.full(len(current_indices), np.log(oracle_prevalence / (1 - oracle_prevalence))))):
                comparison[name] = metrics(current_outcomes, linear)
            predictions.append(comparison)
    suffix = '' if horizon == 180 else '-60d'
    if label_variant != 'legacy':
        suffix += '-' + label_variant
    write_json(destination / ('prediction' + suffix + '.json'), predictions)
    return document


def fit_evidence_variants():
    release = Path('results/evidence/release')
    manifest, digest = verify_release(release)
    if manifest['evidence_extension']['parent_manifest_sha256'] != PIN:
        raise ValueError('Extended release does not inherit pinned features')
    feature_directory = Path('results/preferences')
    feature_manifest = json.loads((feature_directory / 'manifest.json').read_text())
    if feature_manifest['release_manifest_sha256'] != PIN:
        raise ValueError('Feature cache belongs to another parent release')
    for name, checksum in feature_manifest['verified_release_files'].items():
        if name != 'labels.npz' and manifest['files'].get(name) != checksum:
            raise ValueError('Extended release changed feature source: ' + name)
    for name, checksum in feature_manifest['files'].items():
        if sha256_file(feature_directory / name) != checksum:
            raise ValueError('Feature cache changed: ' + name)
    if sha256_file(feature_directory / 'publication_vectors.npy') != feature_manifest['publication_vectors_sha256']:
        raise ValueError('Publication feature cache changed')
    vectors = np.load(feature_directory / 'publication_vectors.npy', allow_pickle=False)
    catalog = load_catalog(release)
    labels = read_labels(release)
    destination = Path('results/evidence/preferences')
    destination.mkdir(exist_ok=True)
    (destination / 'manifest.json').write_bytes((feature_directory / 'manifest.json').read_bytes())
    (destination / 'release_manifest.json').write_bytes((release / 'manifest.json').read_bytes())
    for variant in ('kev', 'extended'):
        document = fit_years(catalog, vectors, labels, manifest, 180, destination,
                             release_digest=digest, label_variant=variant)
        write_json(Path('data/preferences') / ('annual-preferences-' + variant + '.json'), document)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reuse-features', action='store_true')
    parser.add_argument('--evidence-variants', action='store_true', help='Refit KEV and extended labels using the verified existing feature export')
    arguments = parser.parse_args()
    if arguments.evidence_variants:
        fit_evidence_variants()
        return
    release = Path('results/stage1b/release')
    destination = Path('results/preferences')
    destination.mkdir(parents=True, exist_ok=True)
    model_directory = Path('data/preferences')
    model_directory.mkdir(parents=True, exist_ok=True)
    if arguments.reuse_features:
        release_manifest, digest = verify_release(release, PIN)
        catalog = load_catalog(release)
        feature_manifest = json.loads((destination / 'manifest.json').read_text())
        if feature_manifest['release_manifest_sha256'] != digest or sha256_file(destination / 'publication_vectors.npy') != feature_manifest['publication_vectors_sha256']:
            raise ValueError('Feature cache digest mismatch')
        for name, checksum in feature_manifest['files'].items():
            if sha256_file(destination / name) != checksum:
                raise ValueError('Feature export changed')
        vectors = np.load(destination / 'publication_vectors.npy', allow_pickle=False)
    else:
        catalog, vectors, release_manifest = build_feature_export(release, Path('results/stage2'), destination, Path('data/enterprise_products.json'))
    (destination / 'release_manifest.json').write_bytes((release / 'manifest.json').read_bytes())
    labels = read_labels(release)
    for horizon in (180, 60):
        document = fit_years(catalog, vectors, labels, release_manifest, horizon, destination)
        name = 'annual-preferences.json' if horizon == 180 else 'annual-preferences-60d.json'
        write_json(model_directory / name, document)


if __name__ == '__main__':
    main()
