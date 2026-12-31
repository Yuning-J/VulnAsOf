"""Independently check the saved paired predictions and development retrieval tables."""
import argparse
from collections import Counter
import csv
from datetime import date
import gzip
import json
from pathlib import Path
from statistics import median

MODEL_RUN = Path('results/stage3/model_run')


def read_table(path):
    with path.open(newline='') as handle:
        return list(csv.DictReader(handle))


def row_key(row):
    return row['cohort'], row['publication_year'], row['denominator'], row['method']


def count_kev_2024(audit_path):
    """Recompute discordances and model product counts from the saved sets."""
    cells = {(True, True): 'both_match', (False, True): 'only_rule',
             (True, False): 'only_model', (False, False): 'neither'}
    counts = Counter()
    identifiers = set()
    with gzip.open(audit_path, 'rt') as handle:
        for line in handle:
            row = json.loads(line)
            assert row['cve'] not in identifiers
            identifiers.add(row['cve'])
            if not row['kev'] or date.fromordinal(row['day']).year != 2024 or not row['truth']:
                continue
            truth = set(map(tuple, row['truth']))
            model = set(map(tuple, row['predictions']['llm-select']))
            rule = set(map(tuple, row['predictions']['description-candidates']))
            model_hit, rule_hit = bool(model & truth), bool(rule & truth)
            counts[cells[(model_hit, rule_hit)]] += 1
            counts['eligible'] += 1
            counts['model_match'] += model_hit
            counts['rule_match'] += rule_hit
            counts['model_products'] += len(model)
            counts['model_true_products'] += len(model & truth)
            assert set(map(tuple, row['predictions']['description-candidates+llm-select'])) == model | rule
    return counts, len(identifiers)


def check_candidate_cells(retrieval, methods):
    for row in retrieval:
        totals = {}
        for field in row:
            if field not in ('cohort', 'publication_year'):
                totals[field] = int(row[field])
        assert totals['top20_hit'] + totals['no_dated_target'] + totals['available_but_top20_missed'] == totals['eligible']
        assert (totals['top20_hit_invalid_or_missing'] + totals['top20_hit_valid_abstain']
                + totals['top20_hit_valid_wrong_selection'] + totals['top20_hit_selected_hit']) == totals['top20_hit']
        assert (totals['top20_hit_selected_mixed'] + totals['top20_hit_selected_all_correct']) == totals['top20_hit_selected_hit']
        model = methods[(row['cohort'], row['publication_year'], 'full_kit', 'llm-select')]
        assert int(model['matched']) == totals['top20_hit_selected_hit']
        assert int(model['true_positive_products']) == totals['top20_true_products_selected']


def check_paired(directory):
    """Cross-check the audit, strict evaluator and candidate diagnostic counts."""
    expected = next(row for row in read_table(directory / 'paired_contrasts.csv')
                    if row['cohort'] == 'kev' and row['publication_year'] == '2024')
    strict_rows = read_table(directory / 'llm_results.csv')
    original = next(row for row in strict_rows
                    if row['cohort'] == 'kev' and row['publication_year'] == '2024' and row['denominator'] == 'full_kit')
    counts, identifiers = count_kev_2024(directory / 'per_cve_audit.jsonl.gz')
    for name in ('eligible', 'both_match', 'only_rule', 'only_model', 'neither'):
        assert counts[name] == int(expected[name]), name
    assert counts['eligible'] == int(original['eligible'])
    assert counts['model_match'] == int(original['matched'])
    assert counts['model_true_products'] == int(original['true_positive_products'])
    assert counts['model_products'] == int(original['predicted_products'])

    methods = {}
    for row in read_table(directory / 'paired_methods.csv'):
        methods[row_key(row)] = row
    for row in strict_rows:
        key = row_key(row)
        checked = methods[key]
        for field in ('matched', 'eligible', 'predicted_products', 'true_positive_products', 'unknown',
                      'nonempty_predictions', 'known_no_match', 'source_unknown'):
            assert checked[field] == row[field], (key, field)
    retrieval = read_table(directory / 'candidate_diagnostics.csv')
    check_candidate_cells(retrieval, methods)
    verification = {'audit_keys': identifiers, 'cohort': 'KEV 2024', 'counts': counts, 'pass': True,
                    'old_evaluator_cells_matched': len(strict_rows), 'reconciled_candidate_cells': len(retrieval)}
    (directory / 'independent_check.json').write_text(json.dumps(verification, indent=2) + '\n')
    print(dict(counts))


def check_development(directory, replies_path):
    """Check depth counts and calibrate the token estimate on development only."""
    cases = {}
    for row in read_table(directory / 'retrieval_development_cases.csv'):
        cases[row['cve']] = row
    for row in read_table(directory / 'retrieval_development_depth.csv'):
        limit = row['limit']
        hits = []
        for case in cases.values():
            hits.append(int(case[f'true_top_{limit}']))
        assert len(hits) == int(row['eligible'])
        assert sum(bool(hit) for hit in hits) == int(row['hit_cves'])
        assert sum(hits) == int(row['true_products'])
        assert sum(int(case['truth_products']) for case in cases.values()) == int(row['truth_products'])

    estimates, observed, ratios = [], [], []
    with replies_path.open() as handle:
        for line in handle:
            reply = json.loads(line)
            if reply['cve_id'] in cases:
                estimated = int(cases[reply['cve_id']]['estimated_tokens_top_20'])
                actual = reply['prompt_tokens']
                estimates.append(estimated)
                observed.append(actual)
                ratios.append(actual / estimated)
    assert len(estimates) == len(cases)
    calibration = {'development_rows': len(cases), 'depth_counts_match': True,
        'top20_estimated_prompt_tokens_median': median(estimates), 'top20_observed_prompt_tokens_median': median(observed),
        'top20_observed_prompt_tokens_max': max(observed), 'top20_actual_divided_by_estimate_median': median(ratios),
        'top20_actual_exceeds_estimate_count': sum(actual > estimated for actual, estimated in zip(observed, estimates, strict=True))}
    (directory / 'retrieval_development_check.json').write_text(json.dumps(calibration, indent=2) + '\n')
    print(calibration)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, default=MODEL_RUN, help='Directory with the evaluation tables and audit')
    parser.add_argument('--replies', type=Path, default=MODEL_RUN / 'product_results/replies_main/outputs.jsonl')
    args = parser.parse_args()
    check_paired(args.destination)
    check_development(args.destination, args.replies)


if __name__ == '__main__':
    main()
