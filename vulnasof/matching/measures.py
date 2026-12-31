"""Set precision, explicit uncertainty, and first observed matching times."""
from collections import Counter

from vulnasof.matching.records import facts_on


def count_prediction(counts, prediction, truth):
    true_positives = len(prediction.products & truth)
    counts['eligible'] += 1
    counts['matched'] += bool(true_positives)
    counts['unknown'] += prediction.unknown and not true_positives
    counts['known_no_match'] += not prediction.unknown and not true_positives
    counts['source_unknown'] += prediction.unknown
    counts['predicted_products'] += len(prediction.products)
    counts['true_positive_products'] += true_positives
    counts['nonempty_predictions'] += bool(prediction.products)
    counts['macro_precision_sum'] += true_positives / len(prediction.products) if prediction.products else 0


def candidate_days(record, dictionary, cutoff):
    days = {record.published}
    for points in (record.configurations, record.affected):
        for day, value in points:
            days.add(day)
    for position, (day, names) in enumerate(record.affected):
        end = record.affected[position + 1][0] if position + 1 < len(record.affected) else cutoff + 1
        for vendor, product in names or ():
            for score, triple, created in dictionary.candidates(vendor, product):
                if day <= created < end:
                    days.add(created)
            for triple, created in dictionary.exact.get((vendor.lower(), product.lower()), ()):
                if day <= created < end:
                    days.add(created)
    for retired, resumed in record.pauses:
        days.update((retired, resumed))
    if record.rejected:
        days.add(record.rejected)
    eligible_days = []
    for day in days:
        if record.published <= day <= cutoff:
            eligible_days.append(day)
    return sorted(eligible_days)


def first_matches(record, methods, dictionary, cutoff):
    first = {}
    uncertain = Counter()
    for day in candidate_days(record, dictionary, cutoff):
        facts = facts_on(record, day)
        for method in methods:
            if method.name in first:
                continue
            prediction = method.match(facts, day)
            uncertain[method.name] |= prediction.unknown
            if prediction.products & record.truth:
                first[method.name] = day
        if len(first) == len(methods):
            break
    return first, uncertain
