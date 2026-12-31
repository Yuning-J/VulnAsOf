"""Independent stage-2 measure-2 audit, raw schema-5 files and raw dictionary.

No matching module, compact input cache, primary aggregation or KM helper is
imported. Recomputes all 2024 KEV predictions, first days and yearly measures.
"""
import argparse
from collections import Counter, defaultdict
from datetime import date
import csv
import gzip
import statistics
import json
from pathlib import Path
import re
import tarfile

import numpy as np

from vulnasof.signals.files import sha256_file, verify_release, write_json


def read_selected(path, columns):
    points = defaultdict(list)
    with path.open() as handle:
        for line in handle:
            column, day, value = json.loads(line)
            if column in columns:
                points[column].append((day, value))
    return points


def state(points, day):
    value = None
    for effective_day, current in points:
        if effective_day <= day:
            value = current
    return value


def triples(roots):
    if roots is None:
        return None
    products = set()
    nodes = list(roots)
    while nodes:
        node = nodes.pop(0)
        nodes.extend(node['children'])
        for match in node['matches']:
            if match['vulnerable']:
                # Parse criteria independently, rather than trusting product projection.
                fields = re.findall(r'(?:\\.|[^:\\])+', match['criteria'])
                if len(fields) != 13:
                    raise ValueError('Invalid independent CPE split')
                products.add(tuple(fields[2:5]))
    return products


def names(entries):
    if entries is None:
        return None
    pairs = set()
    for entry in entries:
        affected = entry['affected']
        statuses = []
        for version in affected.get('versions', []):
            statuses.append(version['status'])
        if affected.get('defaultStatus') == 'affected' or 'affected' in statuses:
            pairs.add((affected.get('vendor', '').lower(), affected.get('product', '').lower()))
    return pairs


def raw_dictionary(path, wanted, cutoff):
    dictionary = defaultdict(dict)
    with tarfile.open(path, 'r|gz') as archive:
        for member in archive:
            if not member.isfile() or not member.name.endswith('.json'):
                continue
            with archive.extractfile(member) as handle:
                chunk = json.load(handle)
            for wrapper in chunk['products']:
                entry = wrapper['cpe']
                fields = re.findall(r'(?:\\.|[^:\\])+', entry['cpeName'])
                triple = tuple(fields[2:5])
                pair = (triple[1].lower(), triple[2].lower())
                if pair not in wanted:
                    continue
                created = date.fromisoformat(entry['created'][:10]).toordinal()
                if created <= cutoff:
                    dictionary[pair][triple] = min(created, dictionary[pair].get(triple, created))
    return dictionary


def read_final_truth(manifest, identifiers, columns):
    wanted = set()
    for column in columns:
        wanted.add(str(identifiers[column]))
    truth = {}
    for source in manifest['snapshot']['feeds']:
        path = Path(source['file'])
        if sha256_file(path) != source['sha256']:
            raise ValueError('Independent terminal feed checksum failure')
        with gzip.open(path, 'rt') as handle:
            feed = json.load(handle)
        for wrapper in feed['vulnerabilities']:
            cve = wrapper['cve']
            if cve['id'] not in wanted:
                continue
            previous = truth.get(cve['id'])
            if previous is not None and previous[0] > cve['lastModified']:
                continue
            products = set()
            pending = list(cve.get('configurations', []))
            while pending:
                node = pending.pop()
                pending.extend(node.get('nodes', []))
                for match in node.get('cpeMatch', []):
                    if match['vulnerable']:
                        fields = re.findall(r'(?:\\.|[^:\\])+', match['criteria'])
                        products.add(tuple(fields[2:5]))
            truth[cve['id']] = (cve['lastModified'], products)
    targets = {}
    for identifier, (modified, products) in truth.items():
        targets[identifier] = products
    return targets


def visible(column, published, rejected, pauses, day):
    if day < published or (rejected and day >= rejected):
        return False
    for pause_column, retired, resumed in pauses:
        if pause_column == column and retired <= day < resumed:
            return False
    return True


def predict(method, column, day, published, rejected, pauses, configurations, affected, dictionary):
    if not visible(column, published, rejected, pauses, day):
        return set(), False
    if method == 'nvd-cpe':
        products = triples(state(configurations, day))
        return products or set(), products is None
    pairs = names(state(affected, day))
    products = set()
    for pair in pairs or ():
        for triple, created in dictionary.get(pair, {}).items():
            if created <= day:
                products.add(triple)
    return products, pairs is None


def km_median(observations):
    events, censored = Counter(), Counter()
    for duration, event in observations:
        if event:
            events[duration] += 1
        else:
            censored[duration] += 1
    risk, survival = len(observations), 1.0
    for duration in sorted(set(events) | set(censored)):
        survival = survival * (risk - events[duration]) / risk
        if survival <= .5:
            return str(duration)
        risk -= events[duration] + censored[duration]
    return ''


def audit(release, dictionary_path, directory):
    manifest, digest = verify_release(release, '92b2620956cf24f71ff5f2993bb5d3912d369bc014f56c375a0159e0f5007873')
    cutoff = manifest['last_day']
    with np.load(release / 'catalog.npz') as archive:
        identifiers, published_days = archive['identifiers'], archive['published']
    with np.load(release / 'labels.npz') as archive:
        kev, evidence = archive['kev'], archive['evidence_all']
    rejected = np.load(release / 'rejections.npy')
    columns = set()
    for column, published in enumerate(published_days):
        if date.fromordinal(int(published)).year == 2024 and kev[column]:
            columns.add(column)
    final_truth = read_final_truth(manifest, identifiers, columns)
    configurations = read_selected(release / 'configurations.jsonl', columns)
    affected = read_selected(release / 'affected_products.jsonl', columns)
    wanted = set()
    for points in affected.values():
        for day, entries in points:
            wanted.update(names(entries) or ())
    dictionary = raw_dictionary(dictionary_path, wanted, cutoff)
    primary = {}
    with (directory / 'kev_predictions.jsonl').open() as handle:
        for line in handle:
            prediction = json.loads(line)
            if prediction['year'] == '2024' and prediction['method'] in ('nvd-cpe', 'cna-exact'):
                primary[(prediction['cve'], prediction['moment'], prediction['method'])] = prediction
    counts = defaultdict(Counter)
    observations = defaultdict(list)
    differences, prediction_comparisons, first_comparisons = [], 0, 0
    excluded = 0
    for column in sorted(columns):
        identifier, published = str(identifiers[column]), int(published_days[column])
        truth = final_truth[identifier]
        if not truth:
            excluded += 1
            continue
        for method in ('nvd-cpe', 'cna-exact'):
            candidates = {published}
            for effective, roots in configurations[column]:
                candidates.add(effective)
            for effective, entries in affected[column]:
                candidates.add(effective)
                for pair in names(entries) or ():
                    candidates.update(dictionary.get(pair, {}).values())
            for pause_column, retired, resumed in manifest['snapshot'].get('rejection_pauses', []):
                if pause_column == column:
                    candidates.update((retired, resumed))
            first, uncertain = None, False
            for day in sorted(candidates):
                if not published <= day <= cutoff:
                    continue
                products, unknown = predict(method, column, day, published, int(rejected[column]), manifest['snapshot'].get('rejection_pauses', []), configurations[column], affected[column], dictionary)
                uncertain |= unknown
                if products & truth:
                    first = day
                    break
            observations[method].append(((first or cutoff) - published, first is not None))
            for moment, day in (('publication', published), ('evidence', int(evidence[column])), ('kev_listing', int(kev[column])), ('snapshot', cutoff)):
                totals = counts[(moment, method)]
                if not day:
                    totals['missing_label'] += 1
                    continue
                if day > cutoff:
                    totals['outside_followup'] += 1
                    continue
                products, unknown = predict(method, column, day, published, int(rejected[column]), manifest['snapshot'].get('rejection_pauses', []), configurations[column], affected[column], dictionary)
                correct = len(products & truth)
                totals['eligible'] += 1
                totals['matched'] += bool(correct)
                totals['unknown'] += unknown and not correct
                totals['known_no_match'] += not unknown and not correct
                totals['source_unknown'] += unknown
                totals['predicted_products'] += len(products)
                totals['true_positive_products'] += correct
                totals['nonempty_predictions'] += bool(products)
                totals['macro_precision_sum'] += correct / len(products) if products else 0
                totals['before_publication'] += day < published
                key = (identifier, moment, method)
                expected = primary.pop(key, None)
                if expected is None or expected['products'] != json.loads(json.dumps(sorted(products))):
                    differences.append([key, 'products'])
                if expected is not None:
                    if expected['unknown'] != unknown or expected['truth'] != json.loads(json.dumps(sorted(truth))):
                        differences.append([key, 'unknown/truth'])
                    if expected['first_day'] != first or expected['unknown_before_first_or_censor'] != uncertain:
                        differences.append([key, 'first/uncertain'])
                prediction_comparisons += 1
                first_comparisons += 1
    if primary:
        differences.append(['extra primary predictions', len(primary)])
    aggregate_cells = 0
    with (directory / 'kev_moments.csv').open() as handle:
        for row in csv.DictReader(handle):
            key = (row['moment'], row['method'])
            if row['publication_year'] != '2024' or row['method'] not in observations:
                continue
            for field in ('eligible', 'matched', 'unknown', 'known_no_match', 'source_unknown', 'predicted_products', 'true_positive_products', 'nonempty_predictions', 'before_publication', 'missing_label', 'outside_followup'):
                aggregate_cells += 1
                if int(row[field]) != counts[key][field]:
                    differences.append([key, field, row[field], counts[key][field]])
            expected_precision = counts[key]['true_positive_products'] / counts[key]['predicted_products'] if counts[key]['predicted_products'] else ''
            if row['micro_precision'] != str(expected_precision):
                differences.append([key, 'micro_precision'])
            aggregate_cells += 1
            expected_macro = counts[key]['macro_precision_sum'] / counts[key]['nonempty_predictions'] if counts[key]['nonempty_predictions'] else ''
            if row['macro_precision'] != str(expected_macro):
                differences.append([key, 'macro_precision'])
            aggregate_cells += 1
    with (directory / 'kev_delays.csv').open() as handle:
        for row in csv.DictReader(handle):
            if row['publication_year'] == '2024' and row['method'] in observations:
                durations = observations[row['method']]
                observed = []
                for duration, event in durations:
                    if event:
                        observed.append(duration)
                observed.sort()
                expected = {'eligible': len(durations), 'observed': len(observed), 'right_censored': len(durations) - len(observed),
                    'observed_p25': observed[round((len(observed) - 1) * .25)] if observed else '',
                    'observed_median': statistics.median(observed) if observed else '',
                    'observed_p75': observed[round((len(observed) - 1) * .75)] if observed else '',
                    'km_median': km_median(durations)}
                for field, value in expected.items():
                    if row[field] != str(value):
                        differences.append([row['method'], field])
                    aggregate_cells += 1
    summary = {'agreement': not differences, 'manifest_sha256': digest, 'dictionary_sha256': sha256_file(dictionary_path),
        'kev_2024_total': len(columns), 'excluded_without_truth': excluded,
        'prediction_comparisons': prediction_comparisons, 'first_day_and_uncertainty_comparisons': first_comparisons,
        'aggregate_cells': aggregate_cells, 'differences': differences,
        'independence': 'Raw release JSONL and raw dictionary; own CPE parser, affected status filter, visibility, date lookup, exact index, counts and KM. No primary method classes or reduced inputs imported.'}
    write_json(directory / 'independent_check.json', summary)
    if differences:
        raise ValueError('Independent matching audit disagrees; see independent_check.json')
    print(json.dumps(summary, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path, default=Path('results/stage1b/release'))
    parser.add_argument('--dictionary', type=Path, default=Path('inputs/raw/cpe_dictionary/nvdcpe-2.0.tar.gz'))
    parser.add_argument('--directory', type=Path, default=Path('results/stage2'))
    args = parser.parse_args()
    audit(args.release, args.dictionary, args.directory)


if __name__ == '__main__':
    main()
