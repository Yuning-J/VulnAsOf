"""Parse selection replies and score the complete kit plus successful-reply subset."""
import argparse
from collections import Counter, defaultdict
from datetime import date
import json
from pathlib import Path

from experiments.extraction.run_extraction import read_jsonl
from experiments.matching_inputs import load_final_truth, read_records
from experiments.stage2_matching import write_counts
from experiments.stage3_inputs import POST_RELEASE
from vulnasof.matching.llm_selection import parse_selection
from vulnasof.matching.measures import count_prediction
from vulnasof.matching.types import Matches
from vulnasof.signals.files import sha256_file, write_json


def classify_reply(reply, supplied_input, source_unknown):
    """Return the selection, completion status, and any strict parse error."""
    unknown = Matches(frozenset(), True)
    if reply is None:
        return unknown, 'missing', ''
    if reply.get('finish_reason') == 'length':
        return unknown, 'truncated', ''
    if 'error' in reply:
        return unknown, 'request_error', ''
    try:
        prediction = parse_selection(reply.get('content'), supplied_input)
    except ValueError as error:
        return unknown, 'invalid', str(error)
    return Matches(prediction.products, source_unknown), 'valid', ''


def evaluate_replies(inputs, replies, truth, metadata):
    """Reject foreign/duplicate keys; score missing/invalid replies as unknown empty.

    Return grouped stage-2 counts and explicit parse/completion status counts.
    """
    supplied = {}
    unknown_sources = {}
    for record in inputs:
        identifier = record['cve_id']
        if identifier in supplied:
            raise ValueError('Duplicate input key: ' + identifier)
        supplied[identifier] = record['model_input']
        unknown_sources[identifier] = record['source_unknown']
    keyed_replies = {}
    for reply in replies:
        identifier = reply['cve_id']
        if identifier not in supplied or identifier in keyed_replies:
            raise ValueError('Foreign or duplicate reply key: ' + identifier)
        keyed_replies[identifier] = reply
    totals = defaultdict(Counter)
    statuses = Counter()
    for identifier, supplied_input in supplied.items():
        prediction, status, _ = classify_reply(keyed_replies.get(identifier), supplied_input, unknown_sources[identifier])
        statuses[status] += 1
        if not truth[identifier]:
            statuses['no_truth'] += 1
            continue
        published, is_kev = metadata[identifier]
        year = str(date.fromordinal(published).year)
        cohorts = ['kit_all']
        if is_kev:
            cohorts.append('kev')
        if published >= POST_RELEASE:
            cohorts.append('post_model_release')
            if is_kev:
                cohorts.append('post_model_release_kev')
        for cohort in cohorts:
            count_prediction(totals[(cohort, year, 'full_kit', 'llm-select')], prediction, truth[identifier])
            if status == 'valid':
                count_prediction(totals[(cohort, year, 'valid_replies', 'llm-select')], prediction, truth[identifier])
    return totals, statuses


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, default=Path('results/stage3/llm_kit/inputs.jsonl.gz'))
    parser.add_argument('--replies', type=Path, required=True)
    parser.add_argument('--destination', type=Path, required=True)
    arguments = parser.parse_args()
    arguments.destination.mkdir(parents=True, exist_ok=True)
    truth = load_final_truth(Path('results/stage2/final_truth.jsonl'))
    metadata = {}
    for record in read_records(Path('results/stage2/records.jsonl')):
        metadata[record.identifier] = (record.published, bool(record.kev))
    counts, statuses = evaluate_replies(read_jsonl(arguments.inputs), read_jsonl(arguments.replies), truth, metadata)
    write_counts(arguments.destination / 'llm_results.csv', ['cohort', 'publication_year', 'denominator', 'method'], counts)
    write_json(arguments.destination / 'parse_summary.json', {'counts': statuses,
        'inputs_sha256': sha256_file(arguments.inputs), 'replies_sha256': sha256_file(arguments.replies),
        'truth_sha256': sha256_file(Path('results/stage2/final_truth.jsonl'))})


if __name__ == '__main__':
    main()
