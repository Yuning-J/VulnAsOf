"""Offline artifact checks, sample counts and exact read-only H0 transform parity."""
import ast
from dataclasses import dataclass
from datetime import date
import json
from math import exp, fsum, isfinite
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np

from experiments.matching_inputs import PIN
from vulnasof.preferences.fitting import predict_linear, sigmoid
from vulnasof.preferences.reader import DatedFeatureReader, read_annual_preferences
from vulnasof.preferences.samples import label, sample_indices
from vulnasof.signals.files import sha256_file, verify_release, write_json


def read_h0_transform(source_path):
    """Evaluate only the existing pure Fit/parse_fit definitions without imports.

    AST selection reads consumer code without importing its experiments package
    or writing bytecode into the read-only consumer worktree.
    """
    source = ast.parse(source_path.read_text())
    definitions = []
    for node in source.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in ('Fit', 'parse_fit'):
            definitions.append(node)
    if len(definitions) != 2:
        raise ValueError('Consumer transform definitions changed')
    namespace = {'dataclass': dataclass, 'exp': exp, 'fsum': fsum, 'isfinite': isfinite, '__name__': __name__}
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(source_path), 'exec'), namespace)
    return namespace['parse_fit']


def main():
    destination = Path('results/preferences')
    release = Path('results/stage1b/release')
    manifest, digest = verify_release(release, PIN)
    reader = DatedFeatureReader(destination)
    if digest != reader.manifest['release_manifest_sha256']:
        raise ValueError('Export/release mismatch')
    with np.load(release / 'catalog.npz', allow_pickle=False) as archive:
        publications = archive['published']
        identifiers = archive['identifiers']
    with np.load(release / 'labels.npz', allow_pickle=False) as archive:
        kev = archive['kev']
        evidence = archive['evidence_all']
    vectors = np.load(destination / 'publication_vectors.npy', allow_pickle=False)
    if sha256_file(destination / 'publication_vectors.npy') != reader.manifest['publication_vectors_sha256']:
        raise ValueError('Publication-vector cache changed')
    if set(reader.index) != set(identifiers):
        raise ValueError('Export catalogue coverage mismatch')
    consumer_path = Path('../APTArena-robust-patch-planning/experiments/h0_catalog.py')
    parse_fit = read_h0_transform(consumer_path)
    checked_fits = 0
    compared_predictions = 0
    unpinned_rejections = 0
    sample_checks = []
    for horizon, filename in ((180, 'annual-preferences.json'), (60, 'annual-preferences-60d.json')):
        path = Path('data/preferences') / filename
        document = json.loads(path.read_text())
        if document['source_commit'] != '' or document['features'] != reader.manifest['features']:
            raise ValueError('Unexpected commit pin or feature schema')
        try:
            read_annual_preferences(path)
        except ValueError as error:
            if 'source_commit' not in str(error):
                raise
            unpinned_rejections += 1
        else:
            raise ValueError('Consumer accepted an empty source_commit')
        # The fixture pin below exercises structural/date checks only. It is not
        # saved to either artifact and makes no claim about an upstream commit.
        with TemporaryDirectory(dir=destination) as directory:
            fixture_path = Path(directory) / 'fixture.json'
            fixture = dict(document)
            fixture['source_commit'] = 'a' * 40
            write_json(fixture_path, fixture)
            read_annual_preferences(fixture_path)
        if document['dated_features_manifest_sha256'] != sha256_file(destination / 'manifest.json'):
            raise ValueError('Model/feature manifest mismatch')
        for entry in document['years']:
            year = entry['year']
            for role in ('current', 'prior'):
                indices = sample_indices(publications, manifest['first_day'], manifest['last_day'], year, horizon, prior=role == 'prior')
                fit = entry[role]
                if not len(indices):
                    if fit is not None or not entry[role + '_reason']:
                        raise ValueError('Missing-prior contract failed')
                    continue
                cutoff = date(year, 1, 1).toordinal() if role == 'prior' else manifest['last_day']
                positives = 0
                latest_label_day = 0
                for column in indices:
                    outcome, visible = label(int(publications[column]), int(kev[column]), int(evidence[column]), horizon, cutoff)
                    positives += outcome
                    latest_label_day = max(latest_label_day, visible)
                if (fit['sample_size'] != len(indices) or fit['positives'] != positives
                        or fit['last_outcome_observed'] != date.fromordinal(latest_label_day).isoformat()):
                    raise ValueError('Fit sample or label-visible metadata mismatch')
                expected_dates = {
                    'first_publication': date.fromordinal(int(publications[indices].min())).isoformat(),
                    'last_publication': date.fromordinal(int(publications[indices].max())).isoformat(),
                    'last_followup': date.fromordinal(int(publications[indices].max()) + horizon).isoformat(),
                    'label_observation_cutoff': date.fromordinal(cutoff).isoformat(),
                }
                for name, expected in expected_dates.items():
                    if fit[name] != expected:
                        raise ValueError('Fit training date mismatch: ' + name)
                if not all(np.isfinite(fit[name]).all() for name in ('coefficients', 'fill', 'center', 'scale')):
                    raise ValueError('Nonfinite transform')
                h0_fit = parse_fit(fit, len(document['features']))
                for column in indices[::max(1, len(indices) // 100)]:
                    cve = str(identifiers[column])
                    vector = reader.vector(cve, int(publications[column]))
                    if vector is None or not np.allclose(np.asarray(vector, dtype=float), vectors[column], atol=0, rtol=0, equal_nan=True):
                        raise ValueError('Indexed publication features differ from fit cache')
                    own_score = float(sigmoid(predict_linear([vector], fit))[0])
                    if abs(own_score - h0_fit.score(vector)) > 1e-14:
                        raise ValueError('H0 transform probability mismatch')
                    compared_predictions += 1
                checked_fits += 1
                sample_checks.append({'horizon': horizon, 'year': year, 'role': role,
                                      'sample_size': len(indices), 'positives': positives})
    check = {'passed': True, 'release_files_verified': len(manifest['files']), 'release_manifest_sha256': digest,
             'catalogue_cves': len(identifiers), 'change_points': reader.manifest['change_points'],
             'checked_fits': checked_fits, 'unpinned_artifacts_rejected': unpinned_rejections,
             'publication_vectors_and_exact_h0_probabilities_compared': compared_predictions,
             'consumer_transform_source_sha256': sha256_file(consumer_path),
             'consumer_validation_conflicts': ['null 2021 prior', 'current follow-up crosses evaluation year', 'prior equality on January 1 allowed by task'],
             'samples': sample_checks}
    write_json(destination / 'integrity_check.json', check)
    print(json.dumps(check, indent=2))


if __name__ == '__main__':
    main()
