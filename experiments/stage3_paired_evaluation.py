"""Score the frozen Stage-3 replies and publication-day rules on identical CVEs."""
import argparse
from collections import Counter, defaultdict
from datetime import date
import gzip
import json
from pathlib import Path

import numpy as np

from experiments.decision_chain_inputs import verify_file
from experiments.extraction.run_extraction import read_jsonl
from experiments.matching_inputs import load_dictionary, load_final_truth, read_records
from experiments.stage2_matching import make_methods as make_baseline_methods
from experiments.stage2_matching import write_counts
from experiments.stage3_evaluate_replies import classify_reply
from experiments.stage3_inputs import load_descriptions, read_alias_observations, recovery_facts
from experiments.stage3_recovery import make_methods, publication_order
from vulnasof.evaluation.bootstrap import multinomial_weights
from vulnasof.matching.llm_selection import model_input
from vulnasof.matching.measures import count_prediction
from vulnasof.matching.types import Matches
from vulnasof.signals.files import write_csv, write_json
from vulnasof.sources.products import cpe_product

STAGE3 = Path('results/stage3')
MODEL_RUN = STAGE3 / 'model_run'
KIT = STAGE3 / 'llm_kit'
STAGE2 = Path('results/stage2')
RELEASE = Path('results/stage1b/release')
LIMITS = (1, 3, 5, 10, 20)
RULES = ('nvd-cpe', 'cna-exact', 'cna-normalised', 'either', 'learned-alias', 'description-candidates')
HYBRIDS = ('nvd-cpe', 'description-candidates')
SEED = 20261123
DRAWS = 10000


def read_json(path):
    return json.loads(path.read_text())


def keyed(rows, name, allowed=None):
    indexed = {}
    for row in rows:
        cve = row['cve_id']
        if cve in indexed or (allowed is not None and cve not in allowed):
            raise ValueError(f'Duplicate or foreign {name} key: {cve}')
        indexed[cve] = row
    return indexed


def load_study_inputs(wanted):
    provenance = read_json(STAGE3 / 'provenance.json')
    pins = {}
    for name, digest in provenance['files'].items():
        pins[name] = verify_file(Path(name), digest)
    artifacts = read_json(STAGE3 / 'artifacts.json')
    alias_path = STAGE3 / 'alias_observations.jsonl'
    pins[str(alias_path)] = verify_file(alias_path, artifacts[alias_path.name]['sha256'])
    pins[str(RELEASE / 'manifest.json')] = verify_file(RELEASE / 'manifest.json', provenance['release_manifest_sha256'])
    truth = load_final_truth(STAGE2 / 'final_truth.jsonl')
    records = []
    identifiers = set()
    columns = set()
    for record in read_records(STAGE2 / 'records.jsonl', truth):
        if record.identifier in wanted:
            records.append(record)
            identifiers.add(record.identifier)
            columns.add(record.column)
    if identifiers != wanted:
        raise ValueError('Catalogue and requested CVE sets differ')
    records.sort(key=publication_order)
    descriptions = load_descriptions(RELEASE / 'descriptions.jsonl', columns)
    dictionary = load_dictionary(STAGE2 / 'dictionary.jsonl')
    settings = read_json(STAGE3 / 'frozen_settings.json')
    observations = list(read_alias_observations(alias_path))
    methods, recovery = make_methods(dictionary, observations, settings)
    for method in make_baseline_methods(dictionary, settings['baseline_threshold']):
        methods[method.name] = method
    return records, descriptions, dictionary, methods, recovery, pins


def cohort_keys(record, boundary):
    year = str(date.fromordinal(record.published).year)
    cohorts = ['kit_all', 'kev' if record.kev else 'non_kev']
    if record.published >= boundary:
        cohorts += ['post_model_release', 'post_model_release_kev' if record.kev else 'post_model_release_non_kev']
    keys = []
    for cohort in cohorts:
        keys.extend(((cohort, 'all'), (cohort, year)))
    return keys


def record_retrieval(counts, candidates, predictions, truth, dictionary, day, status):
    selected = predictions['llm-select'].products
    available = dictionary.available_products(truth, day)
    hits = set(candidates) & truth
    counts['eligible'] += 1
    counts['truth_products'] += len(truth)
    counts['available_cve'] += bool(available)
    counts['available_products'] += len(available)
    counts['no_dated_target'] += not available
    counts['available_but_top20_missed'] += bool(available) and not hits
    counts['top20_hit'] += bool(hits)
    counts['top20_hit_selected_hit'] += bool(hits and selected & truth)
    counts['top20_hit_invalid_or_missing'] += bool(hits) and status != 'valid'
    counts['top20_hit_valid_abstain'] += bool(hits) and status == 'valid' and not selected
    counts['top20_hit_valid_wrong_selection'] += bool(hits and selected) and not selected & truth
    counts['top20_hit_selected_mixed'] += bool(selected & truth and selected - truth)
    counts['top20_hit_selected_all_correct'] += bool(selected) and selected <= truth
    counts['top20_true_products'] += len(hits)
    counts['top20_true_products_selected'] += len(selected & truth)
    counts['top20_empty'] += not candidates
    for limit in LIMITS:
        name = f'top_{limit}'
        ranked = candidates[:limit]
        found = set(ranked) & truth
        counts[name + '_hit'] += bool(found)
        counts[name + '_true_products'] += len(found)
        counts[name + '_all_products'] += len(ranked)
    for name in RULES:
        omitted = (predictions[name].products & available) - hits
        counts[name + '_true_products_outside_top20'] += len(omitted)
        counts[name + '_could_rescue_missed_cve'] += bool(omitted) and not hits


def paired_counts(predictions, truth):
    model = predictions['llm-select'].products
    rule = predictions['description-candidates'].products
    return len(model & truth), len(model), len(rule & truth), len(rule)


def contrast_row(cohort, year, patterns):
    vectors = np.asarray(sorted(patterns), dtype=np.int64)
    pattern_counts = []
    for vector in vectors:
        pattern_counts.append(patterns[tuple(vector)])
    multiplicities = np.asarray(pattern_counts)
    eligible = int(multiplicities.sum())
    model_hit, rule_hit = vectors[:, 0] > 0, vectors[:, 2] > 0
    cells = []
    for mask in (model_hit & rule_hit, ~model_hit & rule_hit, model_hit & ~rule_hit, ~model_hit & ~rule_hit):
        cells.append(int(multiplicities[mask].sum()))
    statistics = np.column_stack((model_hit.astype(int) - rule_hit, vectors))
    observed = multiplicities @ statistics
    samples = multinomial_weights(multiplicities, DRAWS, SEED) @ statistics
    cov_bounds = np.quantile(samples[:, 0] / eligible, (0.025, 0.975))
    valid = (samples[:, 2] > 0) & (samples[:, 4] > 0)
    precision_samples = samples[valid, 1] / samples[valid, 2] - samples[valid, 3] / samples[valid, 4]
    precision_delta = observed[1] / observed[2] - observed[3] / observed[4] if observed[2] and observed[4] else ''
    precision_bounds = np.quantile(precision_samples, (0.025, 0.975)) if len(precision_samples) else ('', '')
    return [cohort, year, eligible, *cells, observed[0] / eligible, *cov_bounds,
            precision_delta, *precision_bounds, len(precision_samples)]


def write_tables(destination, counts, cohorts, retrieval, pairs):
    write_counts(destination / 'paired_methods.csv', ['cohort', 'publication_year', 'denominator', 'method'], counts)
    cohort_metrics = set()
    for row in cohorts.values():
        cohort_metrics.update(row)
    cohort_columns = sorted(cohort_metrics)
    write_csv(destination / 'cohort_flow.csv', ['cohort', 'publication_year', *cohort_columns],
              ([*key, *(row[name] for name in cohort_columns)] for key, row in sorted(cohorts.items())))
    retrieval_metrics = set()
    for row in retrieval.values():
        retrieval_metrics.update(row)
    retrieval_columns = sorted(retrieval_metrics)
    write_csv(destination / 'candidate_diagnostics.csv', ['cohort', 'publication_year', *retrieval_columns],
              ([*key, *(row[name] for name in retrieval_columns)] for key, row in sorted(retrieval.items())))
    write_csv(destination / 'paired_contrasts.csv', ['cohort', 'publication_year', 'eligible',
        'both_match', 'only_rule', 'only_model', 'neither', 'coverage_delta', 'coverage_lower_95',
        'coverage_upper_95', 'micro_precision_delta', 'micro_precision_lower_95', 'micro_precision_upper_95',
        'defined_precision_draws'], (contrast_row(*key, patterns) for key, patterns in sorted(pairs.items())))


def evaluate(inputs, replies, destination, manifest):
    print('Reading and verifying the frozen kit, rules and catalogue', flush=True)
    records, descriptions, dictionary, methods, _, pins = load_study_inputs(set(inputs))
    boundary = date.fromisoformat(manifest['model_release_day']).toordinal()
    counts = defaultdict(Counter)
    cohorts = defaultdict(Counter)
    retrieval = defaultdict(Counter)
    pairs = defaultdict(Counter)
    statuses, invalid = Counter(), Counter()
    with gzip.open(destination / 'per_cve_audit.jsonl.gz', 'wt') as audit:
        for position, record in enumerate(records, 1):
            cve, day, truth = record.identifier, record.published, record.truth
            row = inputs[cve]
            supplied = row['model_input']
            facts = recovery_facts(record, day, descriptions)
            reconstructed = model_input(facts, ())
            if (any(reconstructed[key] != supplied[key] for key in ('description', 'affected'))
                    or (facts.description is None or facts.affected is None) != row['source_unknown']):
                raise ValueError(f'Publication-day input reconstruction differs: {cve}')
            candidates = tuple(cpe_product(entry['cpe_name']) for entry in supplied['candidates'])
            if len(candidates) > 20 or len(set(candidates)) != len(candidates):
                raise ValueError(f'Invalid candidate count or duplicate triple: {cve}')
            if any(dictionary.entries.get(triple, day + 1) > day for triple in candidates):
                raise ValueError(f'Undated candidate: {cve}')
            llm, status, error = classify_reply(replies.get(cve), supplied, row['source_unknown'])
            if status == 'invalid':
                invalid[error] += 1
            statuses[status] += 1
            keys = cohort_keys(record, boundary)
            for key in keys:
                flow = cohorts[key]
                flow['input'] += 1
                flow['reply_' + status] += 1
                flow['truth'] += bool(truth)
                flow['no_truth'] += not truth
                flow['nonempty_no_truth'] += bool(llm.products) and not truth
                flow['valid_none'] += status == 'valid' and not llm.products
                flow['valid_selected'] += status == 'valid' and bool(llm.products)
            predictions = {'llm-select': llm}
            for name in RULES:
                predictions[name] = methods[name].match(facts, day)
            for name in HYBRIDS:
                rule = predictions[name]
                predictions[f'{name}+llm-select'] = Matches(rule.products | llm.products, rule.unknown or llm.unknown)
            predictions.update({'candidate-top1': Matches(frozenset(candidates[:1]), row['source_unknown']),
                                'candidate-top20': Matches(frozenset(candidates), row['source_unknown'])})
            if truth:
                retrieval_counts = Counter()
                record_retrieval(retrieval_counts, candidates, predictions, truth, dictionary, day, status)
                pair = paired_counts(predictions, truth)
                for key in keys:
                    retrieval[key].update(retrieval_counts)
                    pairs[key][pair] += 1
                    for name, prediction in predictions.items():
                        count_prediction(counts[(*key, 'full_kit', name)], prediction, truth)
                        if status == 'valid':
                            count_prediction(counts[(*key, 'valid_replies', name)], prediction, truth)
            true_candidate_positions = []
            for index, triple in enumerate(candidates, 1):
                if triple in truth:
                    true_candidate_positions.append(index)
            sorted_predictions = {}
            for name, prediction in predictions.items():
                sorted_predictions[name] = sorted(prediction.products)
            audit.write(json.dumps({'cve': cve, 'day': day, 'kev': bool(record.kev), 'reply_status': status,
                'parse_error': error, 'candidate_count': len(candidates), 'truth_count': len(truth),
                'true_candidate_positions': true_candidate_positions,
                'truth': sorted(truth), 'predictions': sorted_predictions}, separators=(',', ':')) + '\n')
            if position % 5000 == 0:
                print('Paired publication-day queries:', position, flush=True)
    write_tables(destination, counts, cohorts, retrieval, pairs)
    write_json(destination / 'evaluation_manifest.json', {'kit_records': len(records), 'reply_keys': len(replies),
        'status_counts': statuses, 'invalid_reasons': invalid, 'study_input_sha256': pins,
        'bootstrap': {'unit': 'CVE paired with replacement', 'draws': DRAWS, 'seed': SEED},
        'model_boundary': manifest['model_release_day'], 'note': 'Product-only terminal NVD target, publication-day comparisons.'})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True, help='Directory with outputs.jsonl and run_manifest.json')
    parser.add_argument('--destination', type=Path, default=MODEL_RUN)
    args = parser.parse_args()
    manifest = read_json(KIT / 'manifest.json')
    run = read_json(args.run / 'run_manifest.json')
    inputs_path, replies_path = KIT / 'inputs.jsonl.gz', args.run / 'outputs.jsonl'
    verify_file(inputs_path, manifest['files'][inputs_path.name]['sha256'])
    verify_file(inputs_path, run['inputs_sha256'])
    verify_file(KIT / 'prompt.txt', run['prompt_sha256'])
    verify_file(STAGE3 / 'frozen_settings.json', manifest['frozen_settings_sha256'])
    verify_file(replies_path, run['outputs_sha256'])
    inputs = keyed(read_jsonl(inputs_path), 'input')
    replies = keyed(read_jsonl(replies_path), 'reply', inputs)
    if len(inputs) != manifest['counts']['records'] or len(inputs) != run['inputs']:
        raise ValueError('Input count differs from kit or run manifest')
    if len(replies) != run['completed_before_this_run'] + run['completed_in_this_run']:
        raise ValueError('Reply count differs from run manifest')
    args.destination.mkdir(parents=True, exist_ok=True)
    evaluate(inputs, replies, args.destination, manifest)
    write_json(args.destination / 'qwen_source_manifest.json', run)


if __name__ == '__main__':
    main()
