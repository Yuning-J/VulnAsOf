"""Check the audit replay's saved medians against its contrasts and the published baseline."""
import argparse
import csv
import json
import math
from pathlib import Path
from statistics import median


PUBLISHED_BASELINE = {'total': 52.4, 'matching': 3.2, 'ranking': 27.2, 'interaction': 19.0}
PUBLISHED_BASELINES = {
    'primary': PUBLISHED_BASELINE,
    'CVSS-any': {'total': 11.0, 'matching': 6.0, 'ranking': 0.0, 'interaction': 0.0},
}


def contrast_medians(path, factorial='primary'):
    values = {}
    for effect in PUBLISHED_BASELINE:
        values[effect] = []
    with path.open(newline='', encoding='utf-8') as handle:
        for row in csv.DictReader(handle):
            if (row['factorial'] != factorial or row['publication_year'] != 'all'
                    or not row['inventory'].startswith('sampled_')):
                continue
            denominator = int(row['addressable'])
            if denominator > 0:
                values[row['effect']].append(int(row['difference_cves']) / denominator)
    medians = {}
    for effect, differences in values.items():
        medians[effect] = 100 * median(differences) if differences else None
    return medians


def verify_medians(destination):
    """Rebuild each reported median from integer counts in the saved inventory contrasts."""
    summary = json.loads((destination / 'summary.json').read_text(encoding='utf-8'))
    factorial = summary.get('factorial', 'primary')
    verified = {}
    for name, variant in summary['variants'].items():
        medians = contrast_medians(destination / name / 'contrasts.csv', factorial=factorial)
        for effect, actual in medians.items():
            expected = variant['median_effects_pp'][effect]
            if actual != expected and (actual is None or expected is None
                                       or not math.isclose(actual, expected, rel_tol=0, abs_tol=1e-10)):
                raise ValueError(f'{name} {effect} median differs from summary: {actual} != {expected}')
        verified[name] = medians
    return verified


def verify_published_baseline(baseline, factorial='primary'):
    published = PUBLISHED_BASELINES[factorial]
    for effect, expected in published.items():
        actual = baseline[effect]
        if actual is None or round(actual, 1) != expected:
            raise ValueError(f'Baseline {effect} median differs from the published {expected} pp: {actual}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path, help='Directory produced by the audit replay')
    args = parser.parse_args()
    try:
        summary = json.loads((args.destination / 'summary.json').read_text(encoding='utf-8'))
        factorial = summary.get('factorial', 'primary')
        medians = verify_medians(args.destination)
        verify_published_baseline(medians['baseline'], factorial=factorial)
    except (OSError, ValueError, KeyError, csv.Error) as error:
        parser.exit(1, f'{parser.prog}: {error}\n')
    print(f'Verified medians for {len(medians)} variants ({factorial}) and reproduced the four published baseline medians.')


if __name__ == '__main__':
    main()
