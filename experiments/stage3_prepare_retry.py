"""Prepare the fixed development-only top-50 retry and estimate input tokens."""
import argparse
from collections import Counter
from fractions import Fraction
from pathlib import Path
from statistics import mean, median

from experiments.decision_chain_inputs import verify_file
from experiments.extraction.run_extraction import iter_jsonl
from experiments.stage3_derived_kits import (
    RESPONSE_RESERVE, RETRY_CONTEXT, RETRY_LIMIT, RETRY_README, SERVER_TOKEN_RATIO, derived_row,
    estimate_prompt_tokens, load_representatives, write_derived_kit,
)
from experiments.stage3_evaluate_replies import classify_reply
from experiments.stage3_evaluate_retry import RETRY_KIT, development_main_replies, retry_gate
from experiments.stage3_inputs import recovery_facts
from experiments.stage3_paired_evaluation import KIT, read_json
from experiments.stage3_retrieval import DESTINATION, load_study, read_development_cases, verified_freeze
from vulnasof.signals.files import write_json


def prepare_rows(study, saved, main_replies, representatives, prompt, cases):
    rows = []
    token_counts = []
    counts = Counter()
    for record in study.records:
        cve = record.identifier
        original = study.inputs[cve]
        prediction, status, _ = classify_reply(main_replies.get(cve), original['model_input'],
                                               original['source_unknown'])
        facts = recovery_facts(record, record.published, study.descriptions)
        counts['strictly_valid_none'] += status == 'valid' and not prediction.products
        if not retry_gate(prediction, status, facts):
            continue
        row = saved[cve]
        ranked = row['ranked50']
        if ranked[:20] != row['current']:
            raise ValueError(f'Top 50 prefix differs from the original top 20 for {cve}')
        first = record.truth.intersection(map(tuple, row['current']))
        retry = record.truth.intersection(map(tuple, ranked))
        if (len(first), len(retry)) != (int(cases[cve]['true_top_20']), int(cases[cve]['true_top_50'])):
            raise ValueError(f'Current candidate depths differ from the saved development probe for {cve}')
        counts['gated_top20_hit'] += bool(first)
        counts['gated_top50_hit'] += bool(retry)
        counts['gated_newly_reachable_at_50'] += bool(retry and not first)
        derived = derived_row(original, ranked, representatives, record.published, RETRY_LIMIT)
        estimated = estimate_prompt_tokens(prompt, derived['model_input'])
        if estimated != int(cases[cve]['estimated_tokens_top_50']):
            raise ValueError(f'Prompt size differs from the original depth probe for {cve}')
        token_counts.append(estimated)
        rows.append(derived)
    return rows, token_counts, counts


def cost_summary(token_counts):
    adjusted = []
    for count in token_counts:
        adjusted.append(count * Fraction(str(SERVER_TOKEN_RATIO)))
    budget = RETRY_CONTEXT - RESPONSE_RESERVE
    return {
        'chars_per_estimated_token': 4, 'server_actual_to_estimated_ratio': SERVER_TOKEN_RATIO,
        'context': RETRY_CONTEXT, 'output_reserve': RESPONSE_RESERVE,
        'input_budget': budget,
        'unadjusted_total': sum(token_counts), 'unadjusted_mean': mean(token_counts),
        'unadjusted_median': median(token_counts), 'unadjusted_max': max(token_counts),
        'server_adjusted_total': float(sum(adjusted)), 'server_adjusted_mean': float(mean(adjusted)),
        'server_adjusted_median': float(median(adjusted)), 'server_adjusted_max': float(max(adjusted)),
        'server_adjusted_above_input_budget': sum(value > budget for value in adjusted),
    }


def prepare(retrieval_directory, destination):
    protocol = read_json(retrieval_directory / 'protocol.json')
    frozen, receipt = verified_freeze(retrieval_directory, protocol)
    study = load_study(retrieval_directory, protocol, only_development=True)
    if study.pins != frozen['input_sha256']:
        raise ValueError('Development inputs differ from the frozen settings')
    lists_path = retrieval_directory / 'development_candidates.jsonl.gz'
    verify_file(lists_path, frozen['development_candidates_sha256'])
    saved = {}
    for row in iter_jsonl(lists_path):
        saved[row['cve']] = row
    if saved.keys() != study.inputs.keys():
        raise ValueError('Saved top-50 lists differ from the development split')
    representatives, dictionary_digest = load_representatives()
    main_replies, replies_digest = development_main_replies(study.inputs)
    prompt = (KIT / 'prompt.txt').read_text()
    rows, token_counts, counts = prepare_rows(study, saved, main_replies, representatives, prompt,
        read_development_cases())
    metadata = {'frozen_settings_sha256': receipt['frozen_settings_sha256'],
                'main_replies_sha256': replies_digest, 'dictionary_representatives_sha256': dictionary_digest,
                'gate': frozen['protocol']['retry']}
    kit_manifest = write_derived_kit(destination, rows, RETRY_README, RETRY_LIMIT, metadata)
    write_json(retrieval_directory / 'retry_development.json', {
        'development': len(study.records), 'gated': len(rows), 'gated_share': len(rows) / len(study.records),
        'gate_counts': counts, 'prompt_tokens': cost_summary(token_counts),
        'retry_inputs_sha256': kit_manifest['files']['inputs.jsonl.gz']['sha256'],
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--retrieval-directory', type=Path, default=DESTINATION)
    parser.add_argument('--destination', type=Path, default=RETRY_KIT)
    arguments = parser.parse_args()
    prepare(arguments.retrieval_directory, arguments.destination)


if __name__ == '__main__':
    main()
