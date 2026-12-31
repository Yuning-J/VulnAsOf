"""Partition original Qwen outcomes using its saved per-CVE product audit."""
import argparse
from collections import Counter, defaultdict
import csv
from datetime import date
from pathlib import Path

from experiments.decision_chain_inputs import verify_file
from experiments.extraction.run_extraction import iter_jsonl
from experiments.matching_inputs import load_dictionary
from experiments.stage3_paired_evaluation import MODEL_RUN, STAGE2, read_json
from experiments.stage3_retrieval import DESTINATION, verified_freeze
from vulnasof.signals.files import sha256_file, write_csv, write_json

CATEGORIES = (
    'matched', 'no_dated_dictionary_target', 'dated_target_absent_from_top20',
    'correct_candidate_no_strictly_valid_reply', 'correct_candidate_valid_none_or_wrong_only',
)
RESIDUAL = 'other_inconsistent_saved_audit_status'


def paper_category(row, truth, dictionary):
    selection = truth.intersection(map(tuple, row['predictions']['llm-select']))
    available = dictionary.available_products(truth, row['day'])
    has_candidate = bool(row['true_candidate_positions'])
    reply_status = row['reply_status']
    if selection:
        if has_candidate and available and reply_status == 'valid':
            return CATEGORIES[0]
        return RESIDUAL
    if not available:
        return RESIDUAL if has_candidate else CATEGORIES[1]
    if not has_candidate:
        return CATEGORIES[2]
    if reply_status in ('invalid', 'truncated', 'missing', 'request_error'):
        return CATEGORIES[3]
    if reply_status == 'valid':
        return CATEGORIES[4]
    return RESIDUAL


def paper_counts(audit_rows, dictionary):
    counts = defaultdict(Counter)
    for row in audit_rows:
        truth = set(map(tuple, row['truth']))
        if not truth:
            continue
        year = str(date.fromordinal(row['day']).year)
        category = paper_category(row, truth, dictionary)
        cohorts = ('kit_all', 'kev') if row['kev'] else ('kit_all',)
        for cohort in cohorts:
            counts[cohort, year]['eligible'] += 1
            counts[cohort, year][category] += 1
    return counts


def reconcile(counts, existing_table):
    relative_differences = []
    compared = 0
    for row in existing_table:
        key = row['cohort'], row['publication_year']
        if key not in counts:
            continue
        previous = (
            int(row['eligible']), int(row['top20_hit_selected_hit']), int(row['no_dated_target']),
            int(row['available_but_top20_missed']), int(row['top20_hit_invalid_or_missing']),
            int(row['top20_hit_valid_abstain']) + int(row['top20_hit_valid_wrong_selection']),
        )
        current = tuple(counts[key][name] for name in ('eligible', *CATEGORIES))
        if previous != current:
            relative_differences.append({'cohort': key[0], 'year': key[1],
                                         'saved_counts': previous, 'audit_counts': current})
        compared += 1
    return compared, relative_differences


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, default=DESTINATION)
    arguments = parser.parse_args()
    protocol = read_json(arguments.destination / 'protocol.json')
    frozen, _ = verified_freeze(arguments.destination, protocol)
    dictionary_path = STAGE2 / 'dictionary.jsonl'
    verify_file(dictionary_path, frozen['input_sha256'][str(dictionary_path)])
    audit_path = MODEL_RUN / 'per_cve_audit.jsonl.gz'
    original_table = MODEL_RUN / 'candidate_diagnostics.csv'
    counts = paper_counts(iter_jsonl(audit_path), load_dictionary(dictionary_path))
    with original_table.open() as handle:
        compared, discrepancies = reconcile(counts, csv.DictReader(handle))
    columns = ('eligible', *CATEGORIES)
    if any(group[RESIDUAL] for group in counts.values()):
        columns += (RESIDUAL,)
    rows = []
    for key, group in sorted(counts.items()):
        rows.append([*key, *(group[name] for name in columns)])
    write_csv(arguments.destination / 'paper_decomposition.csv', ['cohort', 'year', *columns], rows)
    write_json(arguments.destination / 'paper_decomposition_check.json', {
        'cohorts_compared': compared, 'discrepancies': discrepancies, 'residual_category': RESIDUAL,
        'residual_cases': sum(group[RESIDUAL] for group in counts.values()),
        'audit_sha256': sha256_file(audit_path), 'candidate_diagnostics_sha256': sha256_file(original_table),
    })
    print(f'Compared {compared} cohorts against saved candidate diagnostics; discrepancies: {len(discrepancies)}')


if __name__ == '__main__':
    main()
