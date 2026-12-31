"""Offline matching-gap experiment; outputs tables, per-CVE audits and provenance."""
import argparse
from collections import Counter, defaultdict
from datetime import date
import fnmatch
import hashlib
import json
from pathlib import Path
import statistics

from experiments.check_products import delay_summary
from experiments.matching_inputs import build_dictionary, build_records, load_dictionary, read_records, build_final_truth, load_final_truth, write_cache_checksums, verify_cache, compare_target
from vulnasof.matching.cna_exact import CnaExact
from vulnasof.matching.cna_normalised import CnaNormalised
from vulnasof.matching.either import Either
from vulnasof.matching.measures import count_prediction, first_matches
from vulnasof.matching.nvd_cpe import NvdCpe
from vulnasof.matching.records import facts_on
from vulnasof.signals.files import sha256_file, write_csv, write_json

COUNT_FIELDS = ('eligible', 'matched', 'unknown', 'known_no_match', 'source_unknown',
                'predicted_products', 'true_positive_products', 'nonempty_predictions', 'macro_precision_sum',
                'missing_label', 'outside_followup', 'before_publication')


def make_methods(dictionary, threshold):
    nvd = NvdCpe()
    cna = CnaNormalised(dictionary, threshold)
    return [nvd, CnaExact(dictionary), cna, Either(nvd, cna)]


def choose_threshold(records_path, dictionary, cutoff, destination, truth=None):
    """Deterministic 2,000-CVE development sample; pre-2023 publication only."""
    candidates = []
    for record in read_records(records_path, truth):
        if record.published >= date(2023, 1, 1).toordinal() or not record.truth:
            continue
        facts = facts_on(record, cutoff)
        if not facts.affected or not any(vendor and product for vendor, product in facts.affected):
            continue
        rank = hashlib.sha256(record.identifier.encode()).hexdigest()
        candidates.append((rank, record))
    candidates.sort(key=development_rank)
    sample = candidates[:2000]
    totals = {}
    audit = []
    for threshold in (0.8, 0.85, 0.9, 0.95, 1.0):
        method = CnaNormalised(dictionary, threshold)
        counts = Counter()
        for rank, record in sample:
            prediction = method.match(facts_on(record, cutoff), cutoff)
            count_prediction(counts, prediction, record.truth)
            audit.append([record.identifier, date.fromordinal(record.published).isoformat(), threshold,
                          json.dumps(facts_on(record, cutoff).affected), json.dumps(sorted(record.truth)),
                          json.dumps(sorted(prediction.products))])
        precision = counts['true_positive_products'] / counts['predicted_products'] if counts['predicted_products'] else 0
        recall = counts['matched'] / counts['eligible']
        # Coverage rewards at least one correct product per CVE; precision penalizes every extra product.
        objective = 1.25 * precision * recall / (0.25 * precision + recall) if precision + recall else 0
        totals[threshold] = {'counts': dict(counts), 'micro_precision': precision, 'matchable_share': recall, 'coverage_precision_f0_5': objective}
    scores = []
    for candidate, measures in totals.items():
        scores.append((measures['coverage_precision_f0_5'], candidate))
    threshold = max(scores)[1]
    write_csv(destination / 'development_predictions.csv', ['cve', 'published', 'threshold', 'affected_names', 'true_products', 'predicted_products'], audit)
    identifiers = []
    for rank, record in sample:
        identifiers.append(record.identifier)
    write_json(destination / 'threshold.json', {'threshold': threshold, 'grid': totals,
        'selection': 'Maximum F0.5 of micro product precision and CVE matchable share; higher threshold breaks ties.',
        'eligible_development_cves': len(candidates), 'sample_size': len(sample), 'sample': identifiers,
        'sample_rule': 'Smallest SHA256(CVE ID), among pre-2023 published CVEs with truth and named affected entries at cutoff.',
        'evaluation_day': date.fromordinal(cutoff).isoformat(),
        'limitation': 'Development uses later observed revisions of older CVEs, not a method frozen before 2023. CVEs published in 2023 onward are held out from threshold choice.'})
    return threshold


def development_rank(candidate):
    return candidate[0]


def build_inventories(path, dictionary, destination):
    source = json.loads(path.read_text())
    inventories = {'enterprise_it': set(), 'perimeter_devices': set(), 'industrial_control': set()}
    definitions = {'enterprise_it': [], 'perimeter_devices': [], 'industrial_control': []}
    for template in source['templates']:
        zone = template['zone']
        name = 'enterprise_it' if zone == 'corporate_it' else 'perimeter_devices' if zone == 'dmz' else 'industrial_control'
        definitions[name].append({'template': template['type'], 'patterns': template['products']})
        for pattern in template['products']:
            for triple in dictionary.entries:
                if all(fnmatch.fnmatchcase(component, glob) for component, glob in zip(triple, pattern, strict=True)):
                    inventories[name].add(triple)
    sets = {}
    for name, products in inventories.items():
        sets[name] = {'definitions': definitions[name], 'products': sorted(products), 'product_count': len(products)}
    write_json(destination / 'inventories.json', {'source': str(path), 'source_sha256': sha256_file(path),
        'illustrative': True, 'rule': 'Source zone grouping; glob expansion over dictionary triples created by cutoff.', 'inventories': sets})
    return inventories


def write_counts(path, dimensions, totals):
    rows = []
    for key, counts in sorted(totals.items()):
        eligible = counts['eligible']
        row = list(key)
        for field in COUNT_FIELDS:
            row.append(counts[field])
        row.extend((counts['matched'] / eligible if eligible else '',
                    counts['unknown'] / eligible if eligible else '',
                    counts['true_positive_products'] / counts['predicted_products'] if counts['predicted_products'] else '',
                    counts['macro_precision_sum'] / counts['nonempty_predictions'] if counts['nonempty_predictions'] else ''))
        rows.append(row)
    write_csv(path, [*dimensions, *COUNT_FIELDS, 'matchable_share', 'unknown_share', 'micro_precision', 'macro_precision'], rows)


def write_delays(path, dimensions, observations):
    rows = []
    for key, durations in sorted(observations.items()):
        simple = []
        for duration, event, uncertain in durations:
            simple.append((duration, event))
        rows.append([*key, *delay_summary(simple), sum(uncertain for duration, event, uncertain in durations)])
    write_csv(path, [*dimensions, 'eligible', 'observed', 'right_censored', 'observed_p25', 'observed_median', 'observed_p75', 'km_median', 'unknown_before_first_or_censor'], rows)


def run_measures(records_path, dictionary, threshold, inventories, cutoff, destination, truth=None):
    methods = make_methods(dictionary, threshold)
    coverage, moments, inventory_counts = defaultdict(Counter), defaultdict(Counter), defaultdict(Counter)
    delays, monthly = defaultdict(list), defaultdict(list)
    exclusions = defaultdict(Counter)
    mismatch_pool = []
    with (destination / 'kev_predictions.jsonl').open('w') as kev_handle, (destination / 'first_matches.csv').open('w') as first_handle:
        first_handle.write('cve,publication_year,method,first_day,delay,event,followup,unknown_before_first_or_censor\n')
        for record in read_records(records_path, truth):
            publication = date.fromordinal(record.published)
            year = str(publication.year)
            excluded = exclusions[year]
            excluded['catalogue'] += 1
            excluded['kev_catalogue'] += bool(record.kev)
            if not record.truth:
                category = 'unknown_final_configuration' if record.truth is None else 'no_final_vulnerable_cpe'
                excluded[category] += 1
                excluded['kev_' + category] += bool(record.kev)
                continue
            excluded['included'] += 1
            excluded['kev_included'] += bool(record.kev)
            for horizon in (0, 7, 30, 90, 365, 'snapshot'):
                day = cutoff if horizon == 'snapshot' else record.published + horizon
                for method in methods:
                    cohorts = ['all', 'kev'] if record.kev else ['all']
                    for cohort in cohorts:
                        counts = coverage[(cohort, year, str(horizon), method.name)]
                        if day > cutoff:
                            counts['outside_followup'] += 1
                            continue
                        prediction = method.match(facts_on(record, day), day)
                        count_prediction(counts, prediction, record.truth)
            first, uncertain = first_matches(record, methods, dictionary, cutoff)
            for method in methods:
                first_day = first.get(method.name)
                duration = (first_day or cutoff) - record.published
                observation = (duration, first_day is not None, bool(uncertain[method.name]))
                if record.kev:
                    delays[(year, method.name)].append(observation)
                if publication.year >= 2023:
                    monthly[(publication.isoformat()[:7], method.name)].append(observation)
                first_handle.write(f'{record.identifier},{year},{method.name},{first_day or ""},{duration},{int(first_day is not None)},{cutoff - record.published},{int(bool(uncertain[method.name]))}\n')
            if record.kev:
                for moment, day in (('publication', record.published), ('evidence', record.evidence), ('kev_listing', record.kev), ('snapshot', cutoff)):
                    for method in methods:
                        counts = moments[(year, moment, method.name)]
                        if not day:
                            counts['missing_label'] += 1
                            continue
                        if day > cutoff:
                            counts['outside_followup'] += 1
                            continue
                        prediction = method.match(facts_on(record, day), day)
                        count_prediction(counts, prediction, record.truth)
                        counts['before_publication'] += day < record.published
                        kev_handle.write(json.dumps({'cve': record.identifier, 'year': year, 'moment': moment, 'method': method.name,
                            'day': day, 'products': sorted(prediction.products), 'truth': sorted(record.truth),
                            'unknown': prediction.unknown, 'first_day': first.get(method.name),
                            'unknown_before_first_or_censor': bool(uncertain[method.name]), 'published': record.published}) + '\n')
                for name, inventory in inventories.items():
                    relevant = inventory & record.truth
                    if not relevant:
                        continue
                    for method in methods:
                        counts = inventory_counts[(name, year, method.name)]
                        counts['affected_kev'] += 1
                        if record.kev > cutoff:
                            counts['outside_followup'] += 1
                            continue
                        prediction = method.match(facts_on(record, record.kev), record.kev)
                        snapshot = method.match(facts_on(record, cutoff), cutoff)
                        counts['eligible_listing'] += 1
                        counts['alerted_listing'] += bool(prediction.products & relevant)
                        counts['unknown_listing'] += prediction.unknown and not bool(prediction.products & relevant)
                        counts['alerted_snapshot'] += bool(snapshot.products & relevant)
            if publication.year >= 2023:
                facts = facts_on(record, cutoff)
                prediction = methods[2].match(facts, cutoff)
                if facts.affected and prediction.products != record.truth:
                    rank = hashlib.sha256(('stage2-errors:' + record.identifier).encode()).hexdigest()
                    mismatch_pool.append((rank, {'cve': record.identifier, 'published': publication.isoformat(),
                        'affected_names': facts.affected, 'true_products': sorted(record.truth),
                        'predicted_products': sorted(prediction.products), 'false_positives': sorted(prediction.products - record.truth),
                        'false_negatives': sorted(record.truth - prediction.products)}))
            if record.column % 25000 == 0:
                print('Measured catalogue', record.column, flush=True)
    write_counts(destination / 'coverage.csv', ['cohort', 'publication_year', 'horizon', 'method'], coverage)
    write_counts(destination / 'kev_moments.csv', ['publication_year', 'moment', 'method'], moments)
    write_delays(destination / 'kev_delays.csv', ['publication_year', 'method'], delays)
    write_delays(destination / 'backlog_monthly.csv', ['publication_month', 'method'], monthly)
    rows = []
    inventory_fields = ['affected_kev', 'eligible_listing', 'alerted_listing', 'unknown_listing', 'alerted_snapshot', 'outside_followup']
    for name in inventories:
        for year in exclusions:
            for method in methods:
                inventory_counts[(name, year, method.name)]
    for key, counts in sorted(inventory_counts.items()):
        row = list(key)
        for field in inventory_fields:
            row.append(counts[field])
        rows.append(row)
    write_csv(destination / 'inventory_kev.csv', ['inventory', 'publication_year', 'method', *inventory_fields], rows)
    write_json(destination / 'exclusions.json', exclusions)
    mismatch_pool.sort(key=development_rank)
    sample = []
    for rank, mismatch in mismatch_pool[:100]:
        sample.append(mismatch)
    write_json(destination / 'mismatch_sample.json', {'population': len(mismatch_pool), 'day': date.fromordinal(cutoff).isoformat(),
        'sampling': '100 smallest SHA256(stage2-errors:CVE ID), held-out 2023+ CVEs with named cutoff affected facts and unequal product sets.',
        'sample': sample})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path, default=Path('results/stage1b/release'))
    parser.add_argument('--dictionary', type=Path, default=Path('inputs/raw/cpe_dictionary/nvdcpe-2.0.tar.gz'))
    parser.add_argument('--destination', type=Path, default=Path('results/stage2'))
    parser.add_argument('--reuse-inputs', action='store_true')
    args = parser.parse_args()
    args.destination.mkdir(parents=True, exist_ok=True)
    if args.reuse_inputs:
        verify_cache(args.destination, args.release)
        provenance = json.loads((args.destination / 'input_provenance.json').read_text())
        cutoff = provenance['last_day']
        dictionary = load_dictionary(args.destination / 'dictionary.jsonl')
    else:
        cutoff = build_records(args.release, args.destination)
        dictionary = build_dictionary(args.dictionary, args.destination, cutoff)
    if not (args.destination / 'final_truth.jsonl').exists():
        build_final_truth(args.release, args.destination)
    truth_provenance = json.loads((args.destination / 'truth_provenance.json').read_text())
    if sha256_file(args.destination / 'final_truth.jsonl') != truth_provenance['truth_file_sha256']:
        raise ValueError('Terminal truth cache checksum mismatch')
    write_cache_checksums(args.destination)
    truth = load_final_truth(args.destination / 'final_truth.jsonl')
    compare_target(args.destination / 'records.jsonl', truth, args.destination)
    threshold = choose_threshold(args.destination / 'records.jsonl', dictionary, cutoff, args.destination, truth)
    print('Selected threshold', threshold, flush=True)
    inventories = build_inventories(Path('data/enterprise_products.json'), dictionary, args.destination)
    run_measures(args.destination / 'records.jsonl', dictionary, threshold, inventories, cutoff, args.destination, truth)


if __name__ == '__main__':
    main()
