"""Freeze identifier retrieval and reranking on development, then evaluate once."""
import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date, datetime, timezone
import csv
from functools import partial
import gzip
import heapq
import json
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory

from experiments.decision_chain_inputs import verify_file
from experiments.extraction.run_extraction import iter_jsonl
from experiments.stage3_inputs import POST_RELEASE, recovery_facts
from experiments.stage3_paired_evaluation import KIT, MODEL_RUN, STAGE3, cohort_keys, load_study_inputs, read_json
from experiments.stage3_retrieval_development import development_inputs
from experiments.stage3_retrieval_metrics import (
    count_retrieval, extension_counts, miss_class, paired_summary, passes_kit_gate,
    summarize_misses, summarize_retrieval,
)
from vulnasof.matching.candidate_reranking import prepend_candidates, ranking_features, rerank
from vulnasof.matching.candidate_retrieval import CandidateRetriever, ranked_score
from vulnasof.matching.identifier_candidates import source_candidates
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.sources.products import cpe_product

DESTINATION = STAGE3 / 'retrieval'


@dataclass
class Study:
    records: list
    descriptions: dict
    inputs: dict
    identifier_states: dict
    retriever: CandidateRetriever
    pins: dict


def read_development_cases():
    with (MODEL_RUN / 'retrieval_development_cases.csv').open() as handle:
        cases = {}
        for row in csv.DictReader(handle):
            cases[row['cve']] = row
    return cases


def is_development(record):
    return bool(record.truth) and not record.kev and date.fromordinal(record.published).year == 2023


def load_study(destination, protocol, *, only_development):
    kit_manifest = read_json(KIT / 'manifest.json')
    inputs_path = KIT / 'inputs.jsonl.gz'
    inputs_digest = verify_file(inputs_path, kit_manifest['files'][inputs_path.name]['sha256'])
    cases = read_development_cases()
    if only_development and development_inputs().keys() != cases.keys():
        raise ValueError('The first-kit development split disagrees with the saved development cases')
    inputs = {}
    seen = set()
    for row in iter_jsonl(inputs_path):
        cve = row['cve_id']
        if cve in seen:
            raise ValueError(f'Duplicate kit input key: {cve}')
        seen.add(cve)
        if not only_development or cve in cases:
            inputs[cve] = row
    if len(seen) != kit_manifest['counts']['records']:
        raise ValueError('Unexpected first-kit size')
    records, descriptions, dictionary, _, recovery, pins = load_study_inputs(set(inputs))
    development = set()
    for record in records:
        if is_development(record):
            development.add(record.identifier)
    if development != cases.keys() or len(development) != 2473:
        raise ValueError('The publication-year/KEV/truth predicate differs from the frozen development list')
    if date.fromisoformat(kit_manifest['model_release_day']).toordinal() != POST_RELEASE:
        raise ValueError('Post-release boundary differs from the first kit')
    states_path = destination / 'identifier_publication_states.jsonl'
    field_audit = read_json(destination / 'field_availability.json')
    if field_audit['kit_inputs_sha256'] != inputs_digest:
        raise ValueError('Identifier field audit and the first kit differ')
    pins[str(states_path)] = verify_file(states_path, field_audit['publication_states_sha256'])
    pins[str(inputs_path)] = inputs_digest
    pins[str(destination / 'field_availability.json')] = sha256_file(destination / 'field_availability.json')
    states = {}
    for row in iter_jsonl(states_path):
        if row['cve'] in inputs:
            states[row['cve']] = row
    previous_settings = read_json(STAGE3 / 'frozen_settings.json')
    if (previous_settings['candidate_pool'] != protocol['lexical_pool']
            or previous_settings['candidate_limit'] != protocol['candidate_limit']):
        raise ValueError('Current retrieval size differs from the protocol')
    retriever = CandidateRetriever(dictionary, recovery, pool_size=protocol['lexical_pool'])
    return Study(records, descriptions, inputs, states, retriever, pins)


def write_row(handle, row):
    handle.write((json.dumps(row, separators=(',', ':')) + '\n').encode())


def gzip_writer(raw):
    return gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0, compresslevel=3)


def saved_candidates(supplied):
    candidates = []
    for item in supplied['model_input']['candidates']:
        candidates.append(cpe_product(item['cpe_name']))
    return candidates


def compare_current(pool, kit_row, limit):
    current = []
    for triple, _ in heapq.nsmallest(limit, pool.items(), key=ranked_score):
        current.append(triple)
    if current != saved_candidates(kit_row):
        raise ValueError(f"Current ranking disagrees with the first kit for {kit_row['cve_id']}")
    return current


def rank_record(study, record, limit, grid, chosen):
    day, cve = record.published, record.identifier
    facts = recovery_facts(record, day, study.descriptions)
    pool = study.retriever.score_pool(facts, day)
    current = compare_current(pool, study.inputs[cve], limit)
    state = study.identifier_states.get(cve, {})
    dictionary = study.retriever.dictionary
    identifiers = source_candidates(dictionary, day, state.get('affected', ()), state.get('applicability', ()))
    row = {'cve': cve, 'day': day, 'kev': bool(record.kev), 'truth': sorted(record.truth),
           'current': current, 'extensions': extension_counts(record.truth, identifiers)}
    if grid is not None:
        features = ranking_features(pool, facts.affected)
        row['identifier_candidates'] = identifiers.candidates
        row['ranked50'] = rerank(pool, features, (0, 0), 50)
        row['grid'] = []
        for weights in grid:
            row['grid'].append(rerank(pool, features, weights, limit))
        return row
    available = dictionary.available_products(record.truth, day)
    ranked = current
    if chosen['variant'] in (2, 3):
        ranked = rerank(pool, ranking_features(pool, facts.affected), chosen['weights'], limit)
    chosen_pool = set(pool)
    if chosen['variant'] in (1, 3):
        ranked = prepend_candidates(identifiers.candidates, ranked, limit)
        chosen_pool.update(identifiers.candidates)
    row['chosen'] = ranked
    row['current_miss'] = miss_class(available, pool.keys(), record.truth.intersection(current))
    row['chosen_miss'] = miss_class(available, chosen_pool, record.truth.intersection(ranked))
    return row


def write_rank_chunk(study, limit, grid, chosen, records, path):
    with path.open('wb') as raw, gzip_writer(raw) as handle:
        for index, record in enumerate(records, 1):
            write_row(handle, rank_record(study, record, limit, grid, chosen))
            if index % 500 == 0:
                print(f'{path.stem}: {index}/{len(records)}', flush=True)


def run_chunks(records, write_chunk, temporary, workers):
    context = get_context('fork')
    paths = []
    processes = []
    for worker in range(workers):
        path = temporary / f'chunk-{worker:02}.jsonl.gz'
        paths.append(path)
        process = context.Process(target=write_chunk, args=(records[worker::workers], path))
        process.start()
        processes.append(process)
    for process in processes:
        process.join()
    if any(process.exitcode for process in processes):
        raise RuntimeError('A retrieval worker failed. See the worker traceback.')
    for path in paths:
        yield from iter_jsonl(path)


def weight_preference(index, grid, counts):
    vendor, product = grid[index]
    return (-counts[index]['hit_cves'], vendor + product, vendor, product)


def build_development(rows, grid, limit):
    current_counts = Counter()
    source_counts = Counter()
    grid_counts = []
    for _ in grid:
        grid_counts.append(Counter())
    extensions = Counter()
    for row in rows:
        truth = set(map(tuple, row['truth']))
        current = list(map(tuple, row['current']))
        source = list(map(tuple, row['identifier_candidates']))
        count_retrieval(current_counts, truth, current, current)
        count_retrieval(source_counts, truth, current, prepend_candidates(source, current, limit))
        for counts, ranked in zip(grid_counts, row['grid'], strict=True):
            count_retrieval(counts, truth, current, map(tuple, ranked))
        extensions.update(row['extensions'])
        extensions['cves_with_dated_identifier_candidates'] += bool(source)
        extensions['dated_identifier_candidate_cve_pairs'] += len(source)
        extensions['dated_identifier_hit_cves'] += bool(truth.intersection(source))
    grid_index = min(range(len(grid)), key=lambda index: weight_preference(index, grid, grid_counts))
    combined_counts = Counter()
    for row in rows:
        truth = set(map(tuple, row['truth']))
        current = list(map(tuple, row['current']))
        source = list(map(tuple, row['identifier_candidates']))
        reranked = list(map(tuple, row['grid'][grid_index]))
        count_retrieval(combined_counts, truth, current, prepend_candidates(source, reranked, limit))
    variants = {
        1: summarize_retrieval(source_counts),
        2: summarize_retrieval(grid_counts[grid_index]),
        3: summarize_retrieval(combined_counts),
    }
    winner = max(variants, key=lambda variant: (variants[variant]['hit_cves'], -variant))
    grid_results = []
    for weights, counts in zip(grid, grid_counts, strict=True):
        grid_results.append({'weights': weights, **summarize_retrieval(counts)})
    return {
        'chosen': {'variant': winner, 'weights': grid[grid_index] if winner in (2, 3) else None},
        'reranking_weights': grid[grid_index],
        'current': summarize_retrieval(current_counts),
        'variants': variants, 'grid': grid_results, 'identifier_and_extension_counts': extensions,
    }, grid_index


def save_development_lists(path, rows, winner, grid_index, limit):
    with path.open('wb') as raw, gzip_writer(raw) as handle:
        for row in sorted(rows, key=lambda row: row['cve']):
            source = list(map(tuple, row['identifier_candidates']))
            ranked = row['current'] if winner == 1 else row['grid'][grid_index]
            ranked = list(map(tuple, ranked))
            if winner in (1, 3):
                ranked = prepend_candidates(source, ranked, limit)
            write_row(handle, {'cve': row['cve'], 'day': row['day'], 'kev': row['kev'], 'truth': row['truth'],
                               'current': row['current'], 'chosen': ranked, 'ranked50': row['ranked50']})


def freeze_development(destination, protocol, workers):
    frozen_path = destination / 'frozen_settings.json'
    if frozen_path.exists():
        raise ValueError('Development settings already exist')
    study = load_study(destination, protocol, only_development=True)
    limit = protocol['candidate_limit']
    grid = []
    for vendor in protocol['weights']:
        for product in protocol['weights']:
            grid.append((vendor, product))
    print(f'Running the declared {len(grid)} grid points on {len(study.records)} development CVEs', flush=True)
    with TemporaryDirectory(dir=destination) as directory:
        write_chunk = partial(write_rank_chunk, study, limit, grid, None)
        rows = list(run_chunks(study.records, write_chunk, Path(directory), workers))
    if len(rows) != len(study.records):
        raise ValueError('Development rows are incomplete')
    summary, grid_index = build_development(rows, grid, limit)
    lists_path = destination / 'development_candidates.jsonl.gz'
    save_development_lists(lists_path, rows, summary['chosen']['variant'], grid_index, limit)
    frozen_settings = {
        'protocol': protocol, 'protocol_sha256': sha256_file(destination / 'protocol.json'),
        'input_sha256': study.pins, 'development_candidates_sha256': sha256_file(lists_path),
        'development_ids': sorted(study.inputs), **summary,
    }
    with frozen_path.open('x') as handle:
        json.dump(frozen_settings, handle, indent=2)
        handle.write('\n')
    timestamp = frozen_path.stat().st_mtime_ns
    write_json(destination / 'freeze_receipt.json', {
        'frozen_settings_sha256': sha256_file(frozen_path),
        'write_time_utc': datetime.fromtimestamp(timestamp / 1e9, timezone.utc).isoformat(),
        'write_time_unix_ns': timestamp,
    })
    print('Wrote freeze receipt', flush=True)


def verified_freeze(destination, protocol):
    path = destination / 'frozen_settings.json'
    receipt = read_json(destination / 'freeze_receipt.json')
    verify_file(path, receipt['frozen_settings_sha256'])
    frozen = read_json(path)
    if frozen['protocol'] != protocol or frozen['protocol_sha256'] != sha256_file(destination / 'protocol.json'):
        raise ValueError('Protocol no longer agrees with the frozen settings')
    return frozen, receipt


def summarize_heldout(rows, records, destination, protocol, receipt, started):
    patterns = defaultdict(Counter)
    current_misses = defaultdict(Counter)
    chosen_misses = defaultdict(Counter)
    extensions = defaultdict(Counter)
    files_seen = set()
    pooled_key = ('kev', '2024–2026')
    candidate_path = destination / 'heldout_candidates.jsonl.gz'
    with candidate_path.open('wb') as raw, gzip_writer(raw) as handle:
        for row in rows:
            cve = row['cve']
            record = records[cve]
            if cve in files_seen:
                raise ValueError(f'Duplicate held-out case {cve}')
            files_seen.add(cve)
            if len(record.truth) != len(row['truth']):
                raise ValueError(f'Truth differs for {cve}')
            write_row(handle, row)
            truth = record.truth
            current = truth.intersection(map(tuple, row['current']))
            chosen = truth.intersection(map(tuple, row['chosen']))
            keys = cohort_keys(record, POST_RELEASE)
            if record.kev and 2024 <= date.fromordinal(record.published).year <= 2026:
                keys.append(pooled_key)
            for key in keys:
                patterns[key][len(current), len(chosen), len(truth)] += 1
                current_misses[key][row['current_miss']] += 1
                chosen_misses[key][row['chosen_miss']] += 1
                extensions[key].update(row['extensions'])
    if files_seen != records.keys():
        raise ValueError('Held-out candidates do not cover precisely the held-out split')
    summaries = []
    draws = protocol['paired_bootstrap']['draws']
    seed = protocol['paired_bootstrap']['seed']
    for key, counts in sorted(patterns.items()):
        summary = paired_summary(counts, draws, seed)
        summary['cohort'], summary['year'] = key
        for method, misses in (('current', current_misses), ('chosen', chosen_misses)):
            expected = summary['eligible'] - summary[f'{method}_hit_cves']
            summary[f'{method}_misses'] = summarize_misses(misses[key], expected)
        summary['vocabulary_extensions'] = dict(extensions[key])
        summaries.append(summary)
    pooled = next(row for row in summaries if (row['cohort'], row['year']) == pooled_key)
    write_json(destination / 'heldout.json', {
        'frozen_settings_sha256': receipt['frozen_settings_sha256'],
        'evaluation_started_utc': started.isoformat(),
        'evaluation_completed_utc': datetime.now(timezone.utc).isoformat(),
        'heldout_candidates_sha256': sha256_file(candidate_path),
        'cohorts': summaries,
        'kit_v2_gate_passed': passes_kit_gate(pooled, protocol['kit_v2_pooled_kev_2024_2026_minimum_increase_pp']),
    })


def evaluate_heldout(destination, protocol, workers):
    frozen, receipt = verified_freeze(destination, protocol)
    if (destination / 'heldout.json').exists():
        raise ValueError('Held-out evaluation has already been written')
    study = load_study(destination, protocol, only_development=False)
    if study.pins != frozen['input_sha256']:
        raise ValueError('Study input digests differ from the frozen settings')
    records = {}
    for record in study.records:
        if record.truth and not is_development(record):
            records[record.identifier] = record
    started = datetime.now(timezone.utc)
    print(f'Evaluating the frozen variant on {len(records)} held-out CVEs', flush=True)
    with TemporaryDirectory(dir=destination) as directory:
        write_chunk = partial(write_rank_chunk, study, protocol['candidate_limit'], None, frozen['chosen'])
        rows = run_chunks(list(records.values()), write_chunk, Path(directory), workers)
        summarize_heldout(rows, records, destination, protocol, receipt, started)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=('development', 'heldout'))
    parser.add_argument('--destination', type=Path, default=DESTINATION)
    parser.add_argument('--workers', type=int, default=4)
    arguments = parser.parse_args()
    if arguments.workers < 1:
        parser.error('--workers must be positive')
    protocol = read_json(arguments.destination / 'protocol.json')
    if arguments.phase == 'development':
        freeze_development(arguments.destination, protocol, arguments.workers)
    else:
        evaluate_heldout(arguments.destination, protocol, arguments.workers)


if __name__ == '__main__':
    main()
