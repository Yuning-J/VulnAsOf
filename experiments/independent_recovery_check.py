"""Independent 2024 KEV publication check: own history join, learning and matcher.

Reads stage-2 serialized dated histories/dictionary and terminal truth directly;
imports no production normalization, recovery, alias learning or metric functions.
"""
from collections import Counter, defaultdict
from datetime import date
from functools import lru_cache
import json
from pathlib import Path
import re
import sys
import unicodedata


@lru_cache(maxsize=200000)
def fold(text, vendor=False):
    words = re.findall(r'[^\W_]+', unicodedata.normalize('NFKC', re.sub(r'\\(.)', r'\1', text)).casefold())
    if vendor:
        while words and words[-1] in ('inc', 'incorporated', 'corp', 'corporation', 'ltd', 'limited', 'llc', 'co', 'company', 'gmbh', 'ag', 'sa', 'se', 'bv', 'ab'):
            words.pop()
    text = ''.join(words)
    if text in ('na', 'none', 'unknown', 'unspecified', 'notapplicable', 'tbd'):
        return ''
    if vendor:
        return {'hewlettpackard': 'hp', 'hewlettpackardenterprise': 'hpe', 'internationalbusinessmachines': 'ibm',
            'microsoftmsft': 'microsoft', 'ciscosystems': 'cisco', 'paloaltonetwork': 'paloaltonetworks',
            'schneiderelectric': 'schneiderelectric', 'delltechnologies': 'dell'}.get(text, text)
    return text


@lru_cache(maxsize=200000)
def cleaned(vendor, product):
    product = re.sub(r'\b(?:version|versions|ver|v)\s*\d[\w.\-]*.*$', '', product, flags=re.I)
    product = re.sub(r'\s+\d+(?:\.\d+)+(?:[\w.\-]*)\s*$', '', product)
    product = re.sub(r'\b(?:series|firmware)\b', '', product.replace('_', ' '), flags=re.I)
    name, owner = fold(product), fold(vendor, True)
    if owner and name.startswith(owner) and len(name) > len(owner):
        name = name[len(owner):]
    return name


@lru_cache(maxsize=200000)
def edit_score(left, right):
    previous = list(range(len(right) + 1))
    for row, left_character in enumerate(left, 1):
        current = [row]
        for column, right_character in enumerate(right, 1):
            current.append(min(current[-1] + 1, previous[column] + 1, previous[column - 1] + (left_character != right_character)))
        previous = current
    return 1 - previous[-1] / max(len(left), len(right)) if left or right else 1.0


def lookup(points, query_day):
    current = None
    for effective, value in points:
        if effective > query_day:
            break
        current = value
    return current


def state(record, query_day):
    if query_day < record[2] or (record[5] and query_day >= record[5]):
        return [], []
    for retired, resumed in record[6]:
        if retired <= query_day < resumed:
            return [], []
    return lookup(record[3], query_day), lookup(record[4], query_day)


def training_events(record, last_day):
    days = {record[2]}
    for points in (record[3], record[4]):
        for effective, value in points:
            days.add(effective)
    if record[5]:
        days.add(record[5])
    for retired, resumed in record[6]:
        days.update((retired, resumed))
    events = []
    previous = {}
    for effective in sorted(days):
        if effective < record[2] or effective >= last_day:
            continue
        configurations, affected = state(record, effective)
        names = []
        for vendor, product in affected or ():
            if fold(vendor, True) and fold(product):
                names.append((vendor, product))
        current = {}
        for vendor, product in names:
            key = fold(vendor, True), fold(product)
            products = set()
            source_name = cleaned(vendor, product)
            for attributes in configurations or ():
                triple = tuple(attributes)
                target_name = cleaned(triple[1], triple[2])
                singleton = len(names) == 1 and len(configurations) == 1
                same = source_name == target_name
                same_vendor = fold(triple[1], True) == key[0]
                if singleton or same or (same_vendor and edit_score(source_name, target_name) >= 0.85):
                    products.add(triple)
            if products:
                current[key] = frozenset(products)
        for key in previous.keys() | current.keys():
            products = current.get(key, frozenset())
            if products != previous.get(key, frozenset()):
                events.append((effective, record[1], record[2], key, products))
        previous = current
    return events


def event_order(event):
    return event[0], event[1], event[3]


def target_order(record):
    return record[2], record[1]


def main():
    destination = Path('results/stage3')
    records = []
    with Path('results/stage2/records.jsonl').open() as handle:
        for line in handle:
            record = json.loads(line)
            if record[2] <= date(2024, 12, 31).toordinal():
                records.append(record)
    events = []
    targets = []
    for position, record in enumerate(records):
        events.extend(training_events(record, date(2024, 12, 1).toordinal()))
        if date.fromordinal(record[2]).year == 2024 and record[7]:
            targets.append(record)
        if position % 50000 == 0:
            print('Independent histories', position, flush=True)
    events.sort(key=event_order)
    dictionary = {}
    groups = defaultdict(list)
    firmware = defaultdict(list)
    with Path('results/stage2/dictionary.jsonl').open() as handle:
        for line in handle:
            attributes, created = json.loads(line)
            triple = tuple(attributes)
            dictionary[triple] = created
            groups[fold(triple[1], True)].append((triple, created, cleaned(triple[1], triple[2])))
            if triple[0] == 'o':
                firmware[(triple[1], cleaned(triple[1], triple[2]))].append(triple)
    truth = {}
    with Path('results/stage2/final_truth.jsonl').open() as handle:
        for line in handle:
            identifier, products = json.loads(line)
            truth[identifier] = frozenset(map(tuple, products))
    settings = json.loads((destination / 'frozen_settings.json').read_text())
    predictions = {}
    unknowns = {}
    votes = defaultdict(dict)
    position = 0
    counts = Counter()
    for record in sorted(targets, key=target_order):
        if not truth[record[1]]:
            continue
        query_day = record[2]
        calendar = date.fromordinal(query_day)
        boundary = date(calendar.year, calendar.month, 1).toordinal()
        while position < len(events) and events[position][0] < boundary:
            effective, identifier, published, key, products = events[position]
            if products:
                votes[key][identifier] = (published, products)
            else:
                votes[key].pop(identifier, None)
            position += 1
        configurations, affected = state(record, query_day)
        prediction = set()
        for vendor, product in affected or ():
            key = fold(vendor, True), fold(product)
            if not all(key):
                continue
            consensus = Counter()
            for identifier, (published, products) in votes[key].items():
                if identifier != record[1] and published < query_day:
                    consensus[products] += 1
            alias = set()
            if consensus:
                products, support = consensus.most_common(1)[0]
                if support >= settings['minimum_support'] and support / consensus.total() >= settings['confidence']:
                    for triple in products:
                        if dictionary.get(triple, query_day + 1) <= query_day:
                            alias.add(triple)
            if alias:
                prediction.update(alias)
                continue
            query = cleaned(vendor, product)
            best = -1.0
            products = set()
            for triple, created, product_name in groups.get(key[0], ()):
                if created > query_day:
                    continue
                score = edit_score(query, product_name)
                if score + 1e-12 < settings['recovery_threshold']:
                    continue
                if score > best + 1e-12:
                    best = score
                    products.clear()
                if abs(score - best) < 1e-12:
                    products.add(triple)
            prediction.update(products)
        # The primary applies firmware preference after unioning all entries.
        for triple in tuple(prediction):
            if triple[0] == 'h':
                for replacement in firmware.get((triple[1], cleaned(triple[1], triple[2])), ()):
                    if dictionary[replacement] <= query_day:
                        prediction.discard(triple)
                        prediction.add(replacement)
        predictions[record[1]] = prediction
        unknowns[record[1]] = affected is None
        correct = len(prediction & truth[record[1]])
        counts['eligible'] += 1
        counts['matched'] += bool(correct)
        counts['predicted_products'] += len(prediction)
        counts['true_positive_products'] += correct
        counts['unknown'] += affected is None and not correct
    serialized = {}
    for identifier, products in predictions.items():
        serialized[identifier] = {'products': sorted(products), 'unknown': unknowns[identifier]}
    (destination / 'independent_predictions.json').write_text(json.dumps({'predictions': serialized, 'counts': dict(counts)}, indent=2) + '\n')
    if (destination / 'heldout.csv').exists():
        compare_predictions(destination)
    else:
        print('Independent predictions ready; compare after primary held-out evaluation finishes.', flush=True)


def compare_predictions(destination):
    independent = json.loads((destination / 'independent_predictions.json').read_text())
    predictions = independent['predictions']
    counts = independent['counts']
    differences = []
    compared = set()
    with (destination / 'predictions.jsonl').open() as handle:
        for line in handle:
            row = json.loads(line)
            if row['year'] != '2024' or row['cohort'] != 'kev' or row['moment'] != 'publication':
                continue
            identifier = row['cve']
            primary = row['predictions']['learned-alias']
            compared.add(identifier)
            expected = predictions[identifier]
            if primary['products'] != expected['products'] or primary['unknown'] != expected['unknown']:
                differences.append(identifier)
    if compared != predictions.keys():
        raise ValueError('Independent and primary cohort keys differ')
    report = {'pass': not differences, 'independent_counts': counts, 'differences': differences,
        'prediction_sets_compared': len(compared), 'matchable_share': counts['matched'] / counts['eligible'],
        'micro_precision': counts['true_positive_products'] / counts['predicted_products'],
        'independence': 'Own history lookup, name normalization, scalar edit distance, alias events, monthly votes, rule matching and aggregation; shared stage-2 serialized source caches only.'}
    (destination / 'independent_check.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report), flush=True)
    if differences:
        raise SystemExit(1)


if __name__ == '__main__':
    if sys.argv[1:] == ['--compare-only']:
        compare_predictions(Path('results/stage3'))
    else:
        main()
