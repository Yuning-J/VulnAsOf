"""Independently count top-20 hits from frozen candidate lists with stdlib only."""
import argparse
from datetime import date
from fractions import Fraction
import gzip
import hashlib
import json
from pathlib import Path

DIRECTORY = Path('results/stage3/retrieval')
TRUTH_PATH = Path('results/stage2/final_truth.jsonl')


def digest(path):
    with path.open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def read_json(path):
    return json.loads(path.read_text())


def read_cohort(path, expected_digest, kev_year=None):
    if digest(path) != expected_digest:
        raise ValueError(f'Candidate file digest mismatch: {path}')
    cohort = {}
    with gzip.open(path, 'rt') as handle:
        for line in handle:
            case = json.loads(line)
            if kev_year is not None and (not case['kev'] or date.fromordinal(case['day']).year != kev_year):
                continue
            cve = case['cve']
            if cve in cohort:
                raise ValueError(f'Duplicate candidate row: {cve}')
            cohort[cve] = case
    return cohort


def terminal_truth(path, wanted):
    truth = {}
    with path.open() as handle:
        for line in handle:
            cve, products = json.loads(line)
            if cve in wanted:
                truth[cve] = set(map(tuple, products))
    if truth.keys() != wanted or not all(truth.values()):
        raise ValueError('Missing terminal NVD truth')
    return truth


def recalled_cases(cohort, truth, limit):
    current_hits = chosen_hits = 0
    for cve, case in cohort.items():
        target = truth[cve]
        hits = []
        for ranking_name in ('current', 'chosen'):
            candidates = case[ranking_name]
            if len(candidates) > limit or len(set(map(tuple, candidates))) != len(candidates):
                raise ValueError(f'Candidate cap or uniqueness violated: {cve}')
            hits.append(any(tuple(candidate) in target for candidate in candidates[:limit]))
        current_hits += hits[0]
        chosen_hits += hits[1]
    return len(cohort), current_hits, chosen_hits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, default=DIRECTORY)
    arguments = parser.parse_args()
    destination = arguments.destination
    frozen_path = destination / 'frozen_settings.json'
    receipt = read_json(destination / 'freeze_receipt.json')
    if digest(frozen_path) != receipt['frozen_settings_sha256']:
        raise ValueError('Unverified freeze')
    frozen = read_json(frozen_path)
    heldout = read_json(destination / 'heldout.json')
    if heldout['frozen_settings_sha256'] != receipt['frozen_settings_sha256']:
        raise ValueError('Held-out evaluation and freeze differ')
    development = read_cohort(destination / 'development_candidates.jsonl.gz', frozen['development_candidates_sha256'])
    kev_2024 = read_cohort(destination / 'heldout_candidates.jsonl.gz', heldout['heldout_candidates_sha256'], kev_year=2024)
    if development.keys() != set(frozen['development_ids']) or development.keys() & kev_2024.keys():
        raise ValueError('Saved cohorts differ from frozen development or overlap')
    if digest(TRUTH_PATH) != frozen['input_sha256'][str(TRUTH_PATH)]:
        raise ValueError('Terminal NVD truth digest mismatch')
    truth = terminal_truth(TRUTH_PATH, development.keys() | kev_2024.keys())
    kev_aggregate = next(row for row in heldout['cohorts'] if row['cohort'] == 'kev' and row['year'] == '2024')
    dev_aggregate = frozen['variants'][str(frozen['chosen']['variant'])]
    expected_dev = dev_aggregate['eligible'], frozen['current']['hit_cves'], dev_aggregate['hit_cves']
    expected_kev = kev_aggregate['eligible'], kev_aggregate['current_hit_cves'], kev_aggregate['chosen_hit_cves']
    checked = {}
    for name, cohort, expected in (('development', development, expected_dev), ('kev_2024', kev_2024, expected_kev)):
        count, current_hits, chosen_hits = recalled_cases(cohort, truth, frozen['protocol']['candidate_limit'])
        if (count, current_hits, chosen_hits) != expected:
            raise ValueError(f'Independent recall does not agree for {name}')
        checked[name] = {
            'eligible': count, 'current_hits': current_hits, 'chosen_hits': chosen_hits,
            'current_candidate_recall': str(Fraction(current_hits, count)),
            'chosen_candidate_recall': str(Fraction(chosen_hits, count)),
        }
    (destination / 'independent_check.json').write_text(json.dumps({'status': 'PASS', **checked}, indent=2) + '\n')


if __name__ == '__main__':
    main()
