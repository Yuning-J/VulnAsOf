"""Independently refit a year from the public gzip export, using SciPy's solver.

No fitting, sample-selection, label or feature-reader code is imported from the
primary implementation. Publication vectors are recovered via raw gzip offsets.
"""
import argparse
from datetime import date
import gzip
import json
from pathlib import Path

import numpy as np
from scipy.optimize import minimize
from scipy.special import expit

from vulnasof.signals.files import sha256_file, write_json


def objective(weights, design, outcomes):
    linear = design @ weights
    return float(np.sum(np.logaddexp(0, linear) - outcomes * linear) + .5 * np.dot(weights[1:], weights[1:]))


def gradient(weights, design, outcomes):
    derivative = design.T @ (expit(design @ weights) - outcomes)
    derivative[1:] += weights[1:]
    return derivative


def hessian(weights, design, outcomes):
    probabilities = expit(design @ weights)
    curvature = design.T @ ((probabilities * (1 - probabilities))[:, None] * design)
    curvature[1:, 1:] += np.eye(design.shape[1] - 1)
    return curvature


def independent_fit(root, year, horizon):
    destination = root / 'results/preferences'
    release = root / 'results/stage1b/release'
    name = 'annual-preferences.json' if horizon == 180 else 'annual-preferences-60d.json'
    document = json.loads((root / 'data/preferences' / name).read_text())
    expected = None
    for entry in document['years']:
        if entry['year'] == year:
            expected = entry['current']
    manifest = json.loads((destination / 'manifest.json').read_text())
    if sha256_file(release / 'manifest.json') != document['release_manifest_sha256']:
        raise ValueError('Release manifest changed')
    for filename, digest in manifest['files'].items():
        if sha256_file(destination / filename) != digest:
            raise ValueError('Feature digest mismatch')
    for filename in ('catalog.npz', 'rejections.npy', 'labels.npz'):
        if sha256_file(release / filename) != manifest['verified_release_files'][filename]:
            raise ValueError('Raw fitting input digest mismatch')
    with np.load(release / 'catalog.npz', allow_pickle=False) as catalog:
        identifiers = catalog['identifiers']
        publications = catalog['published']
    with np.load(release / 'labels.npz', allow_pickle=False) as archive:
        listings = archive['kev']
        evidence = archive['evidence_all']
    with gzip.open(destination / 'index.json.gz', 'rt') as handle:
        index = json.load(handle)
    numeric = []
    outcomes = []
    start = date(year, 1, 1).toordinal()
    end = date(year + 1, 1, 1).toordinal()
    first = date.fromisoformat(manifest['first_day']).toordinal()
    last = date.fromisoformat(manifest['last_day']).toordinal()
    with (destination / 'dated_features.jsonl.gz').open('rb') as archive:
        for column, identifier in enumerate(identifiers):
            publication = int(publications[column])
            if not max(start, first) <= publication < end or publication + horizon > last:
                continue
            offset, length, row_count = index[str(identifier)]
            archive.seek(offset)
            rows = gzip.decompress(archive.read(length)).decode().splitlines()
            selected = None
            for line in rows:
                cve, day, vector = json.loads(line)
                if date.fromisoformat(day).toordinal() <= publication:
                    selected = vector
                else:
                    break
            if selected is None:
                raise ValueError('No exported publication-day vector')
            numeric.append(selected)
            is_positive = any(0 < event <= publication + horizon for event in (listings[column], evidence[column]))
            outcomes.append(int(is_positive))
    numeric = np.asarray(numeric, dtype=float)
    outcomes = np.asarray(outcomes)
    fills = []
    for column in numeric.T:
        known = column[np.isfinite(column)]
        fills.append(float(np.median(known)) if len(known) else 0.0)
    imputed = np.where(np.isnan(numeric), fills, numeric)
    center = np.zeros(numeric.shape[1])
    scale = np.ones(numeric.shape[1])
    center[-1] = np.mean(imputed[:, -1])
    scale[-1] = np.std(imputed[:, -1]) or 1.0
    design = np.column_stack((np.ones(len(numeric)), (imputed - center) / scale))
    initial = np.zeros(design.shape[1])
    initial[0] = np.log(outcomes.mean() / (1 - outcomes.mean()))
    optimum = minimize(objective, initial, args=(design, outcomes), method='trust-exact',
                       jac=gradient, hess=hessian, options={'gtol': 1e-10, 'maxiter': 100})
    # A final Newton correction avoids trust-region termination at floating-point
    # objective resolution; the independently implemented gradient is the check.
    weights = optimum.x
    for iteration in range(5):
        correction = np.linalg.solve(hessian(weights, design, outcomes), gradient(weights, design, outcomes))
        weights -= correction
        if np.max(np.abs(correction)) < 1e-13:
            break
    difference = float(np.max(np.abs(weights - np.r_[expected['intercept'], expected['coefficients']])))
    transform_difference = max(float(np.max(np.abs(np.asarray(fills) - expected['fill']))),
                               float(np.max(np.abs(center - expected['center']))), float(np.max(np.abs(scale - expected['scale']))))
    passed = (difference < 1e-8 and transform_difference < 1e-12 and len(outcomes) == expected['sample_size']
              and int(outcomes.sum()) == expected['positives'])
    check = {'year': year, 'horizon': horizon, 'sample_size': len(outcomes), 'positives': int(outcomes.sum()),
             'max_coefficient_difference': difference, 'max_transform_difference': transform_difference,
             'gradient_max_abs': float(np.max(np.abs(gradient(weights, design, outcomes)))),
             'scipy_status': optimum.message, 'passed': passed}
    suffix = '' if horizon == 180 else '-60d'
    write_json(destination / ('independent_check' + suffix + '.json'), check)
    print(json.dumps(check, indent=2))
    if not passed:
        raise SystemExit('Independent coefficient check failed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--year', type=int, default=2024)
    parser.add_argument('--horizon', type=int, choices=(60, 180), default=180)
    arguments = parser.parse_args()
    independent_fit(Path.cwd(), arguments.year, arguments.horizon)


if __name__ == '__main__':
    main()
