"""Compare the frozen Qwen main run with its concurrency-one repeat."""
import argparse
from collections import Counter
from pathlib import Path

from experiments.decision_chain_inputs import verify_file
from experiments.extraction.run_extraction import read_jsonl
from experiments.matching_inputs import load_final_truth
from experiments.stage3_evaluate_replies import classify_reply
from experiments.stage3_paired_evaluation import MODEL_RUN, STAGE2, keyed, read_json
from vulnasof.matching.measures import count_prediction
from vulnasof.signals.files import write_json


def score_metrics(scores):
    return {'eligible': scores['eligible'], 'matched': scores['matched'],
            'predicted_products': scores['predicted_products'], 'true_products': scores['true_positive_products'],
            'matchable_share': scores['matched'] / scores['eligible'] if scores['eligible'] else None,
            'micro_precision': scores['true_positive_products'] / scores['predicted_products']
            if scores['predicted_products'] else None}


def compare(inputs, main, repeat, truth):
    """Compare archived reply content, parsed products, and truth-based scores."""
    agreement = Counter()
    main_scores, repeat_scores = Counter(), Counter()
    for cve in inputs:
        record = inputs[cve]
        original, rerun = main.get(cve), repeat.get(cve)
        left, left_status, _ = classify_reply(original, record['model_input'], record['source_unknown'])
        right, right_status, _ = classify_reply(rerun, record['model_input'], record['source_unknown'])
        agreement['expected'] += 1
        agreement['main_' + left_status] += 1
        agreement['repeat_' + right_status] += 1
        agreement['shared_reply_rows'] += original is not None and rerun is not None
        agreement['identical_raw_content'] += (original is not None and rerun is not None
                                                and isinstance(original.get('content'), str)
                                                and original['content'] == rerun.get('content'))
        agreement['both_valid'] += left_status == right_status == 'valid'
        agreement['identical_parsed_products'] += (left_status == right_status == 'valid'
                                                   and left.products == right.products)
        if truth[cve]:
            count_prediction(main_scores, left, truth[cve])
            count_prediction(repeat_scores, right, truth[cve])
    main_metrics, repeat_metrics = score_metrics(main_scores), score_metrics(repeat_scores)
    differences = {}
    for metric in ('matchable_share', 'micro_precision'):
        left, right = main_metrics[metric], repeat_metrics[metric]
        differences[metric] = right - left if left is not None and right is not None else None
    return {'agreement': agreement, 'main': main_metrics, 'repeat': repeat_metrics,
            'repeat_minus_main': differences}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--main', type=Path, required=True, help='Main reply JSONL')
    parser.add_argument('--repeat', type=Path, required=True, help='Repeat reply JSONL')
    parser.add_argument('--inputs', type=Path, default=MODEL_RUN / 'inputs_repeat.jsonl.gz')
    parser.add_argument('--destination', type=Path, default=MODEL_RUN / 'repeat',
                        help='Directory for comparison.json')
    args = parser.parse_args()
    inputs = keyed(read_jsonl(args.inputs), 'repeat input')
    main_rows = keyed(read_jsonl(args.main), 'main reply')
    repeat_rows = keyed(read_jsonl(args.repeat), 'repeat reply', inputs)
    if not inputs.keys() <= main_rows.keys():
        raise ValueError('Repeat inputs are not a subset of the main replies')
    main_manifest = read_json(args.main.parent / 'run_manifest.json')
    repeat_manifest = read_json(args.repeat.parent / 'run_manifest.json')
    verify_file(args.main, main_manifest['outputs_sha256'])
    verify_file(args.repeat, repeat_manifest['outputs_sha256'])
    for field in ('model', 'prompt_sha256', 'request'):
        if main_manifest[field] != repeat_manifest[field]:
            raise ValueError(f'Main and repeat settings differ: {field}')
    if len(inputs) != repeat_manifest['inputs']:
        raise ValueError('Repeat input count differs from manifest')
    verify_file(args.inputs, repeat_manifest['inputs_sha256'])
    truth = load_final_truth(STAGE2 / 'final_truth.jsonl')
    comparison = compare(inputs, main_rows, repeat_rows, truth)
    args.destination.mkdir(parents=True, exist_ok=True)
    write_json(args.destination / 'comparison.json', comparison)


if __name__ == '__main__':
    main()
