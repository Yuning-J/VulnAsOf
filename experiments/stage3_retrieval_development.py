"""Diagnose deeper retrieval using only truth-eligible non-KEV 2023 kit CVEs."""
import argparse
from collections import Counter
from datetime import date
import json
from pathlib import Path

from experiments.decision_chain_inputs import verify_file
from experiments.extraction.run_extraction import iter_jsonl
from experiments.matching_inputs import load_final_truth, read_records
from experiments.stage3_inputs import recovery_facts
from experiments.stage3_paired_evaluation import KIT, MODEL_RUN, STAGE2, STAGE3, load_study_inputs, read_json
from vulnasof.matching.candidate_retrieval import CandidateRetriever
from vulnasof.matching.llm_selection import model_input
from vulnasof.matching.names import normalize
from vulnasof.matching.recovery_rules import usable_names
from vulnasof.signals.files import sha256_file, write_csv, write_json
from vulnasof.sources.products import cpe_product

LIMITS = (10, 20, 30, 50, 100, 400)
PROMPT_BUDGET = 16384 - 2000


def development_inputs():
    manifest = read_json(KIT / 'manifest.json')
    inputs_path = KIT / 'inputs.jsonl.gz'
    verify_file(inputs_path, manifest['files'][inputs_path.name]['sha256'])
    truth = load_final_truth(STAGE2 / 'final_truth.jsonl')
    wanted = set()
    for record in read_records(STAGE2 / 'records.jsonl'):
        if not record.kev and date.fromordinal(record.published).year == 2023 and truth[record.identifier]:
            wanted.add(record.identifier)
    inputs = {}
    for row in iter_jsonl(inputs_path):
        if row['cve_id'] in wanted:
            inputs[row['cve_id']] = row['model_input']
    return inputs


def miss_reason(available, first_rank, facts):
    if not available:
        return 'no_dated_dictionary_target'
    if first_rank:
        return 'within_ranked_pool_below_20'
    names = usable_names(facts.affected)
    description = normalize(facts.description or '')
    vendors, products = set(), set()
    for vendor, product in names:
        vendors.add(normalize(vendor, True))
        products.add(normalize(product))
    target_vendors, target_products = set(), set()
    for _, vendor, product in available:
        target_vendors.add(normalize(vendor, True))
        target_products.add(normalize(product))
    vendor_overlap = bool(vendors & target_vendors)
    product_overlap = bool(products & target_products)
    if vendor_overlap and product_overlap:
        return 'outside_pool_vendor_and_product'
    if vendor_overlap:
        return 'outside_pool_vendor_only'
    if product_overlap:
        return 'outside_pool_product_only'
    if any(len(product) >= 3 and product in description for product in target_products):
        return 'outside_pool_description_only'
    if not names and not description:
        return 'outside_pool_no_text'
    return 'outside_pool_no_literal_mention'


def prompt_tokens(system_prompt, supplied, facts, ranked, representatives):
    candidates = model_input(facts, ranked)['candidates']
    for candidate, triple in zip(candidates, ranked, strict=True):
        candidate['cpe_name'] = representatives[triple]
    user_content = json.dumps({**supplied, 'candidates': candidates}, ensure_ascii=False)
    return (len(system_prompt) + len(user_content) + 3) // 4


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, default=MODEL_RUN)
    args = parser.parse_args()
    args.destination.mkdir(parents=True, exist_ok=True)
    print('Loading truth-eligible non-KEV 2023 development records', flush=True)
    inputs = development_inputs()
    records, descriptions, dictionary, _, recovery, _ = load_study_inputs(set(inputs))
    settings = read_json(STAGE3 / 'frozen_settings.json')
    pool_size = settings['candidate_pool']
    retriever = CandidateRetriever(dictionary, recovery, len(dictionary.entries), pool_size)
    path = STAGE3 / 'dictionary_representatives.jsonl'
    verify_file(path, read_json(STAGE3 / 'artifacts.json')[path.name]['sha256'])
    representatives = {}
    with path.open() as handle:
        for line in handle:
            triple, _, cpe = json.loads(line)
            representatives[tuple(triple)] = cpe
    system_prompt = (KIT / 'prompt.txt').read_text()
    counts = {}
    for limit in LIMITS:
        counts[limit] = Counter()
    misses, case_rows, miss_rows = Counter(), [], []
    for position, record in enumerate(records, 1):
        cve, published, truth = record.identifier, record.published, record.truth
        facts = recovery_facts(record, published, descriptions)
        ranked = retriever.retrieve(facts, published)
        supplied = inputs[cve]
        baseline = []
        for candidate in supplied['candidates']:
            baseline.append(cpe_product(candidate['cpe_name']))
        if ranked[:20] != baseline:
            raise ValueError(f'Top-20 does not reconstruct: {cve}')
        available = dictionary.available_products(truth, published)
        first_rank = next((rank for rank, triple in enumerate(ranked, 1) if triple in truth), None)
        if first_rank is None or first_rank > 20:
            reason = miss_reason(available, first_rank, facts)
            misses[reason] += 1
            miss_rows.append([cve, reason, first_rank, len(truth), len(available),
                              json.dumps(sorted(available)), json.dumps(facts.affected)])
        case = [cve, len(truth), len(available), len(ranked), first_rank]
        for limit, totals in counts.items():
            candidates = ranked[:limit]
            tokens = prompt_tokens(system_prompt, supplied, facts, candidates, representatives)
            found = len(set(candidates) & truth)
            totals['hit_cves'] += bool(found)
            totals['true_products'] += found
            totals['truth_products'] += len(truth)
            totals['total_estimated_tokens'] += tokens
            totals['max_estimated_tokens'] = max(totals['max_estimated_tokens'], tokens)
            totals['over_budget'] += tokens > PROMPT_BUDGET
            case.extend((found, tokens))
        case_rows.append(case)
        if position % 250 == 0:
            print('Development queries:', position, flush=True)
    headers = ['cve', 'truth_products', 'available_truth_products', 'pool_returned', 'first_true_rank']
    for limit in LIMITS:
        headers.extend((f'true_top_{limit}', f'estimated_tokens_top_{limit}'))
    write_csv(args.destination / 'retrieval_development_cases.csv', headers, case_rows)
    miss_headers = ['cve', 'reason', 'first_true_rank', 'truth_products', 'available_truth_products',
                    'available_targets', 'day0_affected_names']
    write_csv(args.destination / 'retrieval_development_misses.csv', miss_headers, miss_rows)
    misses_by_reason = {}
    for row in miss_rows:
        misses_by_reason.setdefault(row[1], []).append(row)
    examples = []
    for index in range(30):
        for reason in sorted(misses):
            examples.extend(misses_by_reason[reason][index:index + 1])
        if len(examples) >= 30:
            break
    write_csv(args.destination / 'retrieval_development_examples.csv', miss_headers, examples[:30])
    write_csv(args.destination / 'retrieval_development_depth.csv', ['limit', 'eligible', 'hit_cves', 'cve_recall',
        'true_products', 'truth_products', 'product_recall', 'mean_estimated_prompt_tokens',
        'max_estimated_prompt_tokens', 'prompts_over_context_budget'],
        ([limit, len(records), c['hit_cves'], c['hit_cves'] / len(records), c['true_products'],
          c['truth_products'], c['true_products'] / c['truth_products'], c['total_estimated_tokens'] / len(records),
          c['max_estimated_tokens'], c['over_budget']] for limit, c in counts.items()))
    # Treat 30, 50, and 100 as the three development-only depth alternatives.
    variants = []
    for limit in (20, 30, 50, 100):
        if counts[limit]['over_budget'] == 0:
            variants.append(limit)
    chosen = max(variants, key=lambda k: (counts[k]['hit_cves'], -k)) if variants else None
    write_json(args.destination / 'retrieval_development_summary.json', {'eligible': len(records),
        'miss_counts': misses, 'max_estimated_prompt_tokens': PROMPT_BUDGET, 'candidate_depth_variants': variants,
        'development_choice': chosen, 'status': 'development only', 'chars_per_token': 4,
        'input_sha256': sha256_file(KIT / 'inputs.jsonl.gz')})


if __name__ == '__main__':
    main()
