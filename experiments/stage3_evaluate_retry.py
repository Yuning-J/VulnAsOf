"""Evaluate the fixed Stage-3 development retry with the strict reply parser."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path

from experiments.decision_chain_inputs import verify_file
from experiments.extraction.run_extraction import iter_jsonl
from experiments.stage2_matching import write_counts
from experiments.stage3_derived_kits import RETRY_LIMIT
from experiments.stage3_evaluate_replies import classify_reply
from experiments.stage3_inputs import recovery_facts
from experiments.stage3_paired_evaluation import KIT, MODEL_RUN, STAGE3, keyed, read_json
from experiments.stage3_retrieval import DESTINATION, load_study, verified_freeze
from vulnasof.matching.description_candidates import extract_mentions
from vulnasof.matching.measures import count_prediction
from vulnasof.matching.recovery_rules import usable_names
from vulnasof.signals.files import sha256_file, write_json

MAIN_REPLIES = MODEL_RUN / 'product_results/replies_main/outputs.jsonl'
RETRY_KIT = STAGE3 / 'retry_kit_dev'


def retry_gate(prediction, status, facts):
    """Require a valid abstention and an existing publication-day evidence signal."""
    return status == 'valid' and not prediction.products and bool(
        usable_names(facts.affected) or extract_mentions(facts.description)
    )


def evaluate_case(main_reply, main_input, retry_reply, retry_input, facts):
    original, main_status, _ = classify_reply(main_reply, main_input['model_input'], main_input['source_unknown'])
    should_retry = retry_gate(original, main_status, facts)
    if should_retry != (retry_input is not None):
        raise ValueError(f"Retry input disagrees with the fixed gate for {main_input['cve_id']}")
    if not should_retry:
        return original, original, main_status, None
    retry, retry_status, _ = classify_reply(retry_reply, retry_input['model_input'], retry_input['source_unknown'])
    return original, retry, main_status, retry_status


def development_main_replies(inputs):
    """Verify the archived main run and retain only the development reply keys."""
    run = read_json(MODEL_RUN / 'qwen_source_manifest.json')
    kit = read_json(KIT / 'manifest.json')
    verify_file(KIT / 'inputs.jsonl.gz', run['inputs_sha256'])
    verify_file(KIT / 'prompt.txt', run['prompt_sha256'])
    if run['inputs'] != kit['counts']['records']:
        raise ValueError('The main-run manifest and first kit differ')
    digest = verify_file(MAIN_REPLIES, run['outputs_sha256'])
    replies = {}
    for row in iter_jsonl(MAIN_REPLIES):
        cve = row['cve_id']
        if cve in inputs:
            if cve in replies:
                raise ValueError(f'Duplicate main reply for {cve}')
            replies[cve] = row
    return replies, digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--retry-replies', required=True, type=Path)
    parser.add_argument('--destination', required=True, type=Path)
    arguments = parser.parse_args()
    protocol = read_json(DESTINATION / 'protocol.json')
    frozen, receipt = verified_freeze(DESTINATION, protocol)
    study = load_study(DESTINATION, protocol, only_development=True)
    if study.pins != frozen['input_sha256']:
        raise ValueError('Development inputs differ from the frozen settings')
    main_replies, main_digest = development_main_replies(study.inputs)
    retry_manifest = read_json(RETRY_KIT / 'manifest.json')
    if (retry_manifest['frozen_settings_sha256'] != receipt['frozen_settings_sha256']
            or retry_manifest['main_replies_sha256'] != main_digest
            or retry_manifest['candidate_limit'] != RETRY_LIMIT):
        raise ValueError('Retry kit protocol or provenance differs')
    retry_path = RETRY_KIT / 'inputs.jsonl.gz'
    retry_digest = verify_file(retry_path, retry_manifest['files'][retry_path.name]['sha256'])
    retry_inputs = keyed(iter_jsonl(retry_path), 'retry input', study.inputs)
    retry_replies = keyed(iter_jsonl(arguments.retry_replies), 'retry reply', retry_inputs)
    totals = defaultdict(Counter)
    statuses = Counter()
    for record in study.records:
        cve = record.identifier
        facts = recovery_facts(record, record.published, study.descriptions)
        original, final, main_status, retry_status = evaluate_case(main_replies.get(cve), study.inputs[cve],
            retry_replies.get(cve), retry_inputs.get(cve), facts)
        statuses['main_' + main_status] += 1
        count_prediction(totals[('development', 'main')], original, record.truth)
        count_prediction(totals[('development', 'final')], final, record.truth)
        if retry_status:
            statuses['retry_' + retry_status] += 1
            count_prediction(totals[('gated', 'main')], original, record.truth)
            count_prediction(totals[('gated', 'final')], final, record.truth)
    arguments.destination.mkdir(parents=True, exist_ok=True)
    write_counts(arguments.destination / 'retry_results.csv', ['cohort', 'selection'], totals)
    write_json(arguments.destination / 'retry_parse_summary.json', {
        'counts': statuses, 'frozen_settings_sha256': receipt['frozen_settings_sha256'],
        'main_replies_sha256': main_digest, 'retry_inputs_sha256': retry_digest,
        'retry_replies_sha256': sha256_file(arguments.retry_replies),
    })


if __name__ == '__main__':
    main()
