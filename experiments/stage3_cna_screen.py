"""Screen dated exact CNA names as a protected candidate source on development."""
import argparse
from collections import Counter
import csv
from datetime import date
from pathlib import Path

from experiments.extraction.run_extraction import iter_jsonl
from experiments.matching_inputs import load_dictionary, load_final_truth
from vulnasof.matching.names import normalize
from vulnasof.matching.recovery_rules import usable_names
from vulnasof.signals.files import write_json
from vulnasof.sources.products import cpe_product

ROOT = Path('results')
MODEL = ROOT / 'stage3/model_run'


def screen_candidates(supplied, dictionary, day):
    original = []
    for candidate in supplied['candidates']:
        original.append(cpe_product(candidate['cpe_name']))
    affected = []
    for pair in supplied['affected']:
        affected.append((pair['vendor'], pair['product']))
    protected = set()
    for vendor, product in usable_names(affected):
        group = dictionary.groups.get(normalize(vendor, True), {})
        for target, created in group.get(normalize(product), ()):
            if created <= day:
                protected.add(target)
    retained = []
    for product in original:
        if product in protected:
            retained.append(product)
    promoted = list(dict.fromkeys((*retained, *sorted(protected), *original)))[:20]
    return original, promoted, protected


def screen_development(cases, truth, dictionary, audit_rows, kit_rows):
    days = {}
    for row in audit_rows:
        if row['cve'] in cases:
            assert not row['kev'] and date.fromordinal(row['day']).year == 2023
            days[row['cve']] = row['day']
    assert len(days) == len(cases)
    counts = Counter()
    product_counts = Counter()
    for row in kit_rows:
        cve = row['cve_id']
        if cve not in cases:
            continue
        original, promoted, protected = screen_candidates(row['model_input'], dictionary, days[cve])
        before = set(original) & truth[cve]
        after = set(promoted) & truth[cve]
        assert len(before) == int(cases[cve]['true_top_20'])
        counts['cves'] += 1
        counts['original_hits'] += bool(before)
        counts['promoted_hits'] += bool(after)
        counts['gains'] += bool(after) and not before
        counts['losses'] += bool(before) and not after
        counts['at_least_one_exact_candidate_absent_from_original'] += bool(protected.difference(original))
        counts['protected_candidates_present'] += bool(protected)
        product_counts['true_products'] += len(truth[cve])
        product_counts['original_true_products'] += len(before)
        product_counts['promoted_true_products'] += len(after)
    assert counts['cves'] == len(cases)
    return counts, product_counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, required=True)
    arguments = parser.parse_args()
    with (MODEL / 'retrieval_development_cases.csv').open() as handle:
        cases = {}
        for row in csv.DictReader(handle):
            cases[row['cve']] = row
    truth = load_final_truth(ROOT / 'stage2/final_truth.jsonl')
    dictionary = load_dictionary(ROOT / 'stage2/dictionary.jsonl')
    counts, product_counts = screen_development(cases, truth, dictionary,
        iter_jsonl(MODEL / 'per_cve_audit.jsonl.gz'), iter_jsonl(ROOT / 'stage3/llm_kit/inputs.jsonl.gz'))
    arguments.destination.mkdir(parents=True, exist_ok=True)
    write_json(arguments.destination / 'cna_development_screen.json', {
        'cohort': 'Stage 3 fixed 2023 non-KEV development only',
        'method': 'Protect publication-day same normalized vendor/product dictionary entries at K=20; no threshold fitting.',
        'cve_counts': dict(counts), 'product_counts': dict(product_counts)})
    print(counts)


if __name__ == '__main__':
    main()
