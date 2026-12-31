"""Offline development, frozen held-out recovery evaluation, and LLM input kit."""
import argparse
from collections import Counter, defaultdict
from datetime import date
import json
from pathlib import Path

from experiments.matching_inputs import load_dictionary, read_records, load_final_truth, verify_cache, PIN
from experiments.stage2_matching import write_counts
from experiments.stage3_inputs import FIRST, CUTOFF, SEED, select_cohorts, load_descriptions, recovery_facts, record_identifier
from experiments.stage3_kit import write_kit
from experiments.stage3_dictionary import materialize_kit_dictionary
from vulnasof.matching.alias_learning import learn_observations
from vulnasof.matching.candidate_retrieval import CandidateRetriever
from vulnasof.matching.cna_normalised import CnaNormalised
from vulnasof.matching.description_candidates import DescriptionCandidates
from vulnasof.matching.learned_alias import LearnedAliases
from vulnasof.matching.measures import count_prediction
from vulnasof.matching.recovery import RecoveryMatcher
from vulnasof.signals.files import sha256_file, write_csv, write_json


def evaluate_development(records, descriptions, dictionary, observations, destination):
    """Select threshold/support/confidence using publication-day pre-2023 CVEs."""
    aliases = LearnedAliases(observations)
    recovery = RecoveryMatcher(dictionary, aliases)
    description = DescriptionCandidates(recovery)
    grid = []
    for threshold in (0.85, 0.9, 1.0):
        for support in (1, 2, 3):
            for confidence in (0.8, 0.9, 1.0):
                recovery.threshold = threshold
                aliases.minimum_support = support
                aliases.confidence = confidence
                counts = Counter()
                for record in sorted(records, key=publication_order):
                    facts = recovery_facts(record, record.published, descriptions)
                    count_prediction(counts, description.match(facts, record.published), record.truth)
                precision = counts['true_positive_products'] / counts['predicted_products'] if counts['predicted_products'] else 0
                coverage = counts['matched'] / counts['eligible']
                objective = 1.25 * precision * coverage / (0.25 * precision + coverage) if precision + coverage else 0
                grid.append({'threshold': threshold, 'support': support, 'confidence': confidence,
                             'precision': precision, 'coverage': coverage, 'objective': objective, 'counts': dict(counts)})
    chosen = max(grid, key=development_choice)
    aliases.minimum_support, aliases.confidence = chosen['support'], chosen['confidence']
    recovery.threshold = chosen['threshold']
    retriever = CandidateRetriever(dictionary, recovery)
    candidate_counts = Counter()
    for position, record in enumerate(sorted(records, key=publication_order)):
        facts = recovery_facts(record, record.published, descriptions)
        candidates = set(retriever.retrieve(facts, record.published))
        candidate_counts['eligible'] += 1
        candidate_counts['matched'] += bool(candidates & record.truth)
        if position % 500 == 0:
            print('Development candidate queries', position, flush=True)
    identifiers = []
    for record in records:
        identifiers.append(record.identifier)
    settings = {'baseline_threshold': 0.85, 'recovery_threshold': chosen['threshold'],
        'minimum_support': chosen['support'], 'confidence': chosen['confidence'],
        'candidate_limit': 20, 'candidate_pool': 400, 'trigram_weight': 0.15, 'score_decimals': 12,
        'alias_alignment_threshold': 0.85,
        'development_objective': 'F0.5(micro product precision, CVE matchable share), then higher precision, support, confidence, threshold',
        'retrieval_choice': 'Predeclared lexical/token/trigram ranker; validated on development only; no held-out tuning',
        'development_ids': identifiers, 'development_grid': grid, 'development_candidate_counts': candidate_counts,
        'rules': ['strip repeated vendor prefix', 'strip explicit/dotted version tails and series/firmware words', 'prefer available o counterpart to h', 'monthly alias consensus overrides rule output'],
        'frozen_before_heldout': True}
    write_json(destination / 'frozen_settings.json', settings)
    return settings


def development_choice(measures):
    return measures['objective'], measures['precision'], measures['support'], measures['confidence'], measures['threshold']


def publication_order(record):
    return record.published, record.identifier


def query_order(query):
    return query[0], query[1].identifier, query[2], query[3]


def make_methods(dictionary, observations, settings):
    aliases = LearnedAliases(observations, settings['minimum_support'], settings['confidence'])
    threshold = settings['recovery_threshold']
    methods = {'cna-normalised': CnaNormalised(dictionary, settings['baseline_threshold'])}
    for name, prefix, qualifiers, firmware in (('threshold-control', False, False, False), ('prefix', True, False, False),
            ('qualifiers', True, True, False), ('firmware', True, True, True)):
        methods[name] = RecoveryMatcher(dictionary, None, threshold, prefix, qualifiers, firmware)
    recovery = RecoveryMatcher(dictionary, aliases, threshold)
    methods['learned-alias'] = recovery
    methods['description-candidates'] = DescriptionCandidates(recovery)
    return methods, recovery


def evaluate_heldout(evaluation, kev, descriptions, dictionary, observations, settings, destination):
    methods, recovery = make_methods(dictionary, observations, settings)
    retriever = CandidateRetriever(dictionary, recovery, settings['candidate_limit'], settings['candidate_pool'])
    queries = []
    for record in evaluation:
        queries.append((record.published, record, 'all', 'publication'))
        queries.append((record.evidence, record, 'all', 'evidence'))
        queries.append((record.kev, record, 'all', 'kev_listing'))
    for record in kev:
        queries.append((record.published, record, 'kev', 'publication'))
        queries.append((record.evidence, record, 'kev', 'evidence'))
        queries.append((record.kev, record, 'kev', 'kev_listing'))
    totals = defaultdict(Counter)
    recall = defaultdict(Counter)
    exclusions = defaultdict(Counter)
    with (destination / 'predictions.jsonl').open('w') as audit, (destination / 'candidates.jsonl').open('w') as candidates_audit:
        for position, (day, record, cohort, moment) in enumerate(sorted(queries, key=query_order)):
            year = str(date.fromordinal(record.published).year)
            excluded = exclusions[(cohort, year, moment)]
            excluded['catalogue'] += 1
            if not record.truth:
                excluded['no_truth'] += 1
                continue
            if not day:
                for name in methods:
                    totals[(cohort, year, moment, name)]['missing_label'] += 1
                continue
            if day > CUTOFF:
                for name in methods:
                    totals[(cohort, year, moment, name)]['outside_followup'] += 1
                continue
            facts = recovery_facts(record, day, descriptions)
            predictions = {}
            for name, method in methods.items():
                prediction = method.match(facts, day)
                counts = totals[(cohort, year, moment, name)]
                count_prediction(counts, prediction, record.truth)
                counts['before_publication'] += day < record.published
                predictions[name] = {'products': sorted(prediction.products), 'unknown': prediction.unknown}
            audit.write(json.dumps({'cve': record.identifier, 'cohort': cohort, 'year': year, 'moment': moment,
                'day': day, 'truth': sorted(record.truth), 'predictions': predictions}) + '\n')
            if moment == 'publication':
                candidates = retriever.retrieve(facts, day)
                counts = recall[(cohort, year)]
                counts['eligible'] += 1
                counts['matched'] += bool(set(candidates) & record.truth)
                counts['all_true_products_retrieved'] += record.truth.issubset(candidates)
                counts['truth_products'] += len(record.truth)
                counts['retrieved_truth_products'] += len(set(candidates) & record.truth)
                counts['empty_candidates'] += not candidates
                counts['unknown_description'] += facts.description is None
                counts['unknown_affected'] += facts.affected is None
                candidates_audit.write(json.dumps({'cve': record.identifier, 'cohort': cohort, 'year': year,
                    'candidates': candidates, 'truth': sorted(record.truth)}) + '\n')
            if position % 1000 == 0:
                print('Held-out queries', position, flush=True)
    write_counts(destination / 'heldout.csv', ['cohort', 'publication_year', 'moment', 'method'], totals)
    rows = []
    for key, counts in sorted(recall.items()):
        rows.append([*key, counts['eligible'], counts['matched'], counts['matched'] / counts['eligible'],
            counts['all_true_products_retrieved'], counts['truth_products'], counts['retrieved_truth_products'],
            counts['retrieved_truth_products'] / counts['truth_products'], counts['empty_candidates'],
            counts['unknown_description'], counts['unknown_affected']])
    write_csv(destination / 'candidate_recall.csv', ['cohort', 'publication_year', 'eligible', 'matched', 'candidate_recall',
        'all_true_products_retrieved', 'truth_products', 'retrieved_truth_products', 'micro_product_recall',
        'empty_candidates', 'unknown_description', 'unknown_affected'], rows)
    excluded_rows = []
    for key, counts in sorted(exclusions.items()):
        excluded_rows.append([*key, counts['catalogue'], counts['no_truth']])
    write_csv(destination / 'exclusions.csv', ['cohort', 'year', 'moment', 'catalogue', 'no_truth'], excluded_rows)
    return retriever


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--frozen-settings-sha256', help='Reuse existing development settings only when this digest agrees')
    arguments = parser.parse_args()
    stage2, release, destination = Path('results/stage2'), Path('results/stage1b/release'), Path('results/stage3')
    destination.mkdir(parents=True, exist_ok=True)
    print('Verifying cached inputs', flush=True)
    verify_cache(stage2, release)
    manifest = json.loads((release / 'manifest.json').read_text())
    if sha256_file(release / 'descriptions.jsonl') != manifest['files']['descriptions.jsonl']:
        raise ValueError('Description history digest mismatch')
    truth = load_final_truth(stage2 / 'final_truth.jsonl')
    records = list(read_records(stage2 / 'records.jsonl', truth))
    print('Loaded catalogue', len(records), flush=True)
    dictionary = load_dictionary(stage2 / 'dictionary.jsonl')
    development, evaluation, kev, kit, sampling = select_cohorts(records)
    columns = set()
    for record in development + evaluation + kev + kit:
        columns.add(record.column)
    descriptions = load_descriptions(release / 'descriptions.jsonl', columns)
    print('Learning dated aliases', flush=True)
    observations = learn_observations(records)
    print('Dated alias observations', len(observations), flush=True)
    write_json(destination / 'sampling.json', sampling)
    with (destination / 'alias_observations.jsonl').open('w') as handle:
        for observation in observations:
            handle.write(json.dumps([observation.day, observation.identifier, observation.published, observation.key, sorted(observation.products)]) + '\n')
    if arguments.frozen_settings_sha256:
        if sha256_file(destination / 'frozen_settings.json') != arguments.frozen_settings_sha256:
            raise ValueError('Frozen development settings digest mismatch')
        settings = json.loads((destination / 'frozen_settings.json').read_text())
        if set(settings['development_ids']) != set(map(record_identifier, development)):
            raise ValueError('Development membership changed')
    else:
        settings = evaluate_development(development, descriptions, dictionary, observations, destination)
    digest = sha256_file(destination / 'frozen_settings.json')
    print('Settings frozen', digest, settings['recovery_threshold'], settings['minimum_support'], settings['confidence'], flush=True)
    retriever = evaluate_heldout(evaluation, kev, descriptions, dictionary, observations, settings, destination)
    write_kit(destination / 'llm_kit', kit, descriptions, retriever, sampling, digest)
    materialize_kit_dictionary(destination)
    provenance = {'release_manifest_sha256': PIN, 'sampling': sampling, 'files': {}}
    for path in (stage2 / 'records.jsonl', stage2 / 'dictionary.jsonl', stage2 / 'final_truth.jsonl', release / 'descriptions.jsonl', destination / 'frozen_settings.json'):
        provenance['files'][str(path)] = sha256_file(path)
    write_json(destination / 'provenance.json', provenance)
    print('Recovery experiment complete', flush=True)


if __name__ == '__main__':
    main()
