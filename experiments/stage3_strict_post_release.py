"""Score the post-release Stage-3 subset from the day after the model's release.

The paired evaluation (`experiments.stage3_paired_evaluation`) counts CVEs published on or after
the release day. A CVE published on the release day itself could in principle precede the model's
training cut-off, so this check rescores the subset from the following day on, from the per-CVE
audit of that evaluation, and keeps the inclusive boundary as a check against its tables.
"""
import argparse
from collections import Counter
import gzip
import json
from pathlib import Path

from experiments.stage3_inputs import POST_RELEASE
from experiments.stage3_paired_evaluation import contrast_row
from vulnasof.signals.files import write_json

METHODS = ('cna-normalised', 'description-candidates', 'candidate-top1', 'llm-select', 'candidate-top20')
BOUNDARIES = {'from_release_day': POST_RELEASE, 'after_release_day': POST_RELEASE + 1}


def read_scored_records(handle):
    """Yield audit records that have at least one final NVD product."""
    for line in handle:
        record = json.loads(line)
        if record['truth_count']:
            yield record


def product_set(products):
    triples = set()
    for product in products:
        triples.add(tuple(product))
    return triples


def method_scores(records, method):
    matched = 0
    predicted = 0
    true_positives = 0
    for record in records:
        truth = product_set(record['truth'])
        products = product_set(record['predictions'][method])
        found = len(products & truth)
        matched += bool(found)
        predicted += len(products)
        true_positives += found
    precision = true_positives / predicted if predicted else None
    return {'coverage': matched / len(records), 'micro_precision': precision}


def paired_patterns(records):
    patterns = Counter()
    for record in records:
        truth = product_set(record['truth'])
        model = product_set(record['predictions']['llm-select'])
        rule = product_set(record['predictions']['description-candidates'])
        patterns[(len(model & truth), len(model), len(rule & truth), len(rule))] += 1
    return patterns


def cohort_summary(records):
    row = contrast_row('subset', 'all', paired_patterns(records))
    summary = {'n': len(records), 'coverage_delta': row[7], 'coverage_interval': [row[8], row[9]],
               'micro_precision_delta': row[10], 'micro_precision_interval': [row[11], row[12]]}
    for method in METHODS:
        summary[method] = method_scores(records, method)
    return summary


def summarise(records):
    summary = {}
    for name, boundary in BOUNDARIES.items():
        subset = []
        for record in records:
            if record['day'] >= boundary:
                subset.append(record)
        kev = []
        for record in subset:
            if record['kev']:
                kev.append(record)
        summary[name] = {'all': cohort_summary(subset), 'kev': cohort_summary(kev)}
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit', type=Path, default=Path('results/stage3/model_run/per_cve_audit.jsonl.gz'))
    parser.add_argument('--destination', type=Path, default=Path('results/stage3_strict_post_release'))
    arguments = parser.parse_args()
    arguments.destination.mkdir(parents=True, exist_ok=False)
    with gzip.open(arguments.audit, 'rt') as handle:
        records = list(read_scored_records(handle))
    summary = summarise(records)
    write_json(arguments.destination / 'summary.json', summary)
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
