"""Hand checks, inherited-byte checks, legacy rerun and preference integrity."""
import csv
from datetime import date
import hashlib
import json
from pathlib import Path
import subprocess

import numpy as np

from experiments.matching_inputs import PIN
from vulnasof.labels.store import read_labels
from vulnasof.preferences.fitting import metrics, predict_linear
from vulnasof.preferences.samples import label, sample_indices
from vulnasof.signals.files import sha256_file, verify_release, write_json
from vulnasof.sources.cve_record_history import BoundedHistory
from vulnasof.sources.msrc import parse_vulnerability, plain_description


def hand_checks(source):
    cases = [('2025-Jan.json', 'CVE-2025-21333', 'inferred_initial', '2025-01-14'),
             ('2024-Feb.json', 'CVE-2024-21338', 'revision_to_yes', '2024-02-28'),
             ('2025-Jan.json', 'CVE-2025-21298', 'not_exploited', None)]
    checks = []
    for document, cve, rule, expected in cases:
        vulnerabilities = json.loads((source / 'documents' / document).read_text())['Vulnerability']
        vulnerability = next(entry for entry in vulnerabilities if entry['CVE'] == cve)
        observation = parse_vulnerability(vulnerability)
        expected_day = date.fromisoformat(expected).toordinal() if expected else None
        if observation['rule'] != rule or observation['day'] != expected_day:
            raise ValueError('MSRC hand check failed: ' + cve)
        revisions = []
        for revision in vulnerability['RevisionHistory']:
            revisions.append({'date': revision['Date'], 'description': plain_description(revision)})
        threats = []
        for threat in vulnerability['Threats']:
            if threat['Type'] == 1:
                threats.append(threat['Description']['Value'])
        checks.append({'cve': cve, 'document': document, 'expected_rule': rule,
                       'expected_date': expected, 'passed': True, 'raw_type1_threats': threats,
                       'raw_revisions': revisions})
    return checks


def check_legacy_moments(destination):
    with Path('results/stage2/kev_moments.csv').open() as handle:
        original = list(csv.DictReader(handle))
    with (destination / 'stage2_evidence_moments.csv').open() as handle:
        rerun = list(csv.DictReader(handle))
    compared = 0
    for row in rerun:
        if row['variant'] != 'legacy':
            continue
        previous = next(entry for entry in original if entry['moment'] == 'evidence' and entry['method'] == row['method'] and entry['publication_year'] == row['publication_year'])
        for name in previous:
            if name == 'moment':
                continue
            if row[name] != previous[name]:
                raise ValueError('Stage-2 legacy rerun differs: ' + repr((row, previous)))
            compared += 1
    return compared


def check_preferences(destination, catalog, labels, manifest, release_digest):
    feature_manifest = json.loads(Path('results/preferences/manifest.json').read_text())
    vectors = np.load('results/preferences/publication_vectors.npy', allow_pickle=False)
    publications = catalog['published']
    checks = {}
    for variant in ('kev', 'extended'):
        path = Path('data/preferences') / ('annual-preferences-' + variant + '.json')
        document = json.loads(path.read_text())
        if document['source_commit'] != '' or document['release_manifest_sha256'] != release_digest:
            raise ValueError('Preference source pin or release mismatch')
        if document['dated_features_manifest_sha256'] != sha256_file(Path('results/preferences/manifest.json')):
            raise ValueError('Preference feature manifest mismatch')
        predictions = json.loads((destination / 'preferences' / ('prediction-' + variant + '.json')).read_text())
        count = 0
        for year in document['years']:
            for role in ('current', 'prior'):
                fit = year[role]
                indices = sample_indices(publications, manifest['first_day'], manifest['last_day'], year['year'], 180, prior=role == 'prior')
                if fit is None:
                    if len(indices):
                        raise ValueError('Missing nonempty preference fit')
                    continue
                cutoff = date(year['year'], 1, 1).toordinal() if role == 'prior' else manifest['last_day']
                outcomes = []
                for column in indices:
                    evidence = int(labels['extended_evidence_all'][column]) if variant == 'extended' else 0
                    outcome, visible = label(int(publications[column]), int(labels['kev'][column]), evidence, 180, cutoff)
                    outcomes.append(outcome)
                if fit['sample_size'] != len(indices) or fit['positives'] != sum(outcomes):
                    raise ValueError('Preference cohort mismatch')
                if fit['gradient_max_abs'] > 1e-6 or len(fit['coefficients']) != len(feature_manifest['features']):
                    raise ValueError('Preference convergence or feature mismatch')
                if role == 'current' and year['prior'] is not None:
                    prediction = next(entry for entry in predictions if entry['year'] == year['year'])
                    for model in ('prior', 'current'):
                        recomputed = metrics(np.asarray(outcomes), predict_linear(vectors[indices], year[model]))
                        if recomputed != prediction[model]:
                            raise ValueError('Preference prediction metrics mismatch')
                count += 1
        checks[variant] = {'fits_checked': count, 'source_commit': document['source_commit'],
                            'sha256': sha256_file(path)}
    return checks


def main():
    destination = Path('results/evidence')
    release = destination / 'release'
    manifest, digest = verify_release(release)
    parent, parent_digest = verify_release(Path('results/stage1b/release'), PIN)
    inherited = 0
    for name, checksum in parent['files'].items():
        if name != 'labels.npz':
            if sha256_file(release / name) != checksum:
                raise ValueError('Inherited release file differs')
            inherited += 1
    legacy = read_labels(Path('results/stage1b/release'))
    labels = read_labels(release)
    for name, values in legacy.items():
        if values.dtype != labels[name].dtype or values.tobytes() != labels[name].tobytes():
            raise ValueError('Legacy label column changed: ' + name)
    with np.load(release / 'catalog.npz', allow_pickle=False) as archive:
        catalog = {}
        for name in archive.files:
            catalog[name] = archive[name]
    original_preferences = {}
    for name in ('data/preferences/annual-preferences.json', 'data/preferences/annual-preferences-60d.json'):
        committed = subprocess.check_output(['git', 'show', 'a63eef5:' + name])
        checksum = hashlib.sha256(committed).hexdigest()
        if sha256_file(Path(name)) != checksum:
            raise ValueError('Original preference file changed')
        original_preferences[name] = checksum
    clone = Path('inputs/raw/cve_list_v5/cvelistV5-history.git')
    bounded = BoundedHistory(clone)
    try:
        BoundedHistory(clone, bounded.head)
    except ValueError as error:
        if 'outside the allowed bound' not in str(error):
            raise
    else:
        raise ValueError('Post-bound HEAD request unexpectedly accepted')
    checks = {'passed': True, 'release_manifest_sha256': digest,
              'parent_manifest_sha256': parent_digest, 'inherited_files_identical': inherited,
              'legacy_label_arrays_byte_identical': len(legacy), 'post_bound_request_refused': bounded.head,
              'msrc_hand_checks': hand_checks(Path('inputs/raw/msrc_cvrf')),
              'legacy_stage2_cells_equal': check_legacy_moments(destination),
              'preferences': check_preferences(destination, catalog, labels, manifest, digest),
              'original_preferences_unchanged': True,
              'original_preferences_baseline': {'commit': 'a63eef5', 'files': original_preferences,
                  'note': 'The older preferences artifacts.json predates source_commit pinning; compare the task-start commit bytes.'}}
    write_json(destination / 'checks.json', checks)
    print(json.dumps(checks, indent=2))


if __name__ == '__main__':
    main()
