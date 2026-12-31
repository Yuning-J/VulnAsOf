"""Coverage, source agreement, and stage-2 evidence moments for schema 6."""
from collections import Counter, defaultdict
from datetime import date
from itertools import combinations
import json
from pathlib import Path

import numpy as np

from experiments.matching_inputs import load_dictionary, load_final_truth, read_records, verify_cache
from experiments.stage2_matching import make_methods, write_counts
from vulnasof.labels.extension import SOURCES
from vulnasof.labels.store import read_labels
from vulnasof.matching.measures import count_prediction
from vulnasof.matching.records import facts_on
from vulnasof.signals.files import sha256_file, verify_release, write_csv, write_json


def coverage_rows(publications, labels):
    rows = []
    for year in range(2021, 2027):
        cohort = (publications >= date(year, 1, 1).toordinal()) & (publications < date(year + 1, 1, 1).toordinal())
        kev = cohort & (labels['kev'] > 0)
        non_kev = cohort & (labels['kev'] == 0)
        for source in (*SOURCES, 'adp_poc_or_active', 'extended_non_kev'):
            days = labels[source]
            paired = kev & (days > 0)
            leads = labels['kev'][paired] - days[paired]
            quartiles = np.quantile(leads, [.25, .5, .75]).tolist() if len(leads) else [None] * 3
            rows.append({'publication_year': year, 'source': source, 'catalogue': int(cohort.sum()),
                         'kev': int(kev.sum()), 'kev_with_evidence': int(paired.sum()),
                         'share': float(paired.sum() / kev.sum()) if kev.sum() else None,
                         'lead_p25': quartiles[0], 'lead_median': quartiles[1], 'lead_p75': quartiles[2],
                         'non_kev_with_evidence': int((non_kev & (days > 0)).sum())})
    return rows


def write_coverage(destination, publications, labels):
    rows = coverage_rows(publications, labels)
    write_json(destination / 'coverage.json', rows)
    headers = list(rows[0])
    cells = []
    for row in rows:
        cells.append(list(row.values()))
    write_csv(destination / 'coverage.csv', headers, cells)


def write_agreement(destination, labels):
    summary = []
    histograms = {}
    for first, second in combinations(('kev', *SOURCES), 2):
        paired = (labels[first] > 0) & (labels[second] > 0)
        differences = labels[second][paired] - labels[first][paired]
        quantiles = np.quantile(differences, [0, .25, .5, .75, 1]).tolist() if len(differences) else [None] * 5
        summary.append({'first': first, 'second': second, 'paired': len(differences),
                        'second_earlier': int((differences < 0).sum()), 'same_day': int((differences == 0).sum()),
                        'second_later': int((differences > 0).sum()),
                        'min': quantiles[0], 'p25': quantiles[1], 'median': quantiles[2],
                        'p75': quantiles[3], 'max': quantiles[4]})
        frequencies = Counter(int(value) for value in differences)
        histograms[first + '/' + second] = sorted(frequencies.items())
    write_json(destination / 'agreement.json', summary)
    write_json(destination / 'agreement_histograms.json', histograms)


def evidence_moments(destination, labels, cutoff):
    stage2 = Path('results/stage2')
    verify_cache(stage2, Path('results/stage1b/release'))
    checksums = json.loads((stage2 / 'cache_checksums.json').read_text())
    for name, digest in checksums['files'].items():
        if sha256_file(stage2 / name) != digest:
            raise ValueError('Stage-2 input changed')
    dictionary = load_dictionary(stage2 / 'dictionary.jsonl')
    truth = load_final_truth(stage2 / 'final_truth.jsonl')
    threshold = json.loads((stage2 / 'threshold.json').read_text())['threshold']
    methods = make_methods(dictionary, threshold)
    totals = defaultdict(Counter)
    with (destination / 'stage2_evidence_predictions.jsonl').open('w') as handle:
        for record in read_records(stage2 / 'records.jsonl', truth):
            if not record.kev or not record.truth:
                continue
            year = str(date.fromordinal(record.published).year)
            for variant, column_name in (('legacy', 'evidence_all'), ('extended', 'extended_evidence_all'),
                                         ('extended_non_kev', 'extended_non_kev')):
                day = int(labels[column_name][record.column])
                if variant == 'legacy' and day != record.evidence:
                    raise ValueError('Legacy stage-2 label changed')
                for method in methods:
                    counts = totals[(year, variant, method.name)]
                    if not day:
                        counts['missing_label'] += 1
                        continue
                    if day > cutoff:
                        counts['outside_followup'] += 1
                        continue
                    prediction = method.match(facts_on(record, day), day)
                    count_prediction(counts, prediction, record.truth)
                    counts['before_publication'] += day < record.published
                    handle.write(json.dumps({'cve': record.identifier, 'variant': variant, 'method': method.name,
                                             'day': day, 'products': sorted(prediction.products),
                                             'truth': sorted(record.truth), 'unknown': prediction.unknown}) + '\n')
    write_counts(destination / 'stage2_evidence_moments.csv', ['publication_year', 'variant', 'method'], totals)
    write_json(destination / 'stage2_provenance.json', {'cache': checksums,
        'threshold_sha256': sha256_file(stage2 / 'threshold.json'),
        'old_moments_sha256': sha256_file(stage2 / 'kev_moments.csv'),
        'rule': 'Same final-truth cohort, threshold, dictionary and methods; recorded evidence day including prepublication and KEV fallback; non-KEV-only variant also shown.'})


def main():
    destination = Path('results/evidence')
    release = destination / 'release'
    manifest, digest = verify_release(release)
    labels = read_labels(release)
    with np.load(release / 'catalog.npz', allow_pickle=False) as catalog:
        publications = catalog['published']
    write_coverage(destination, publications, labels)
    write_agreement(destination, labels)
    evidence_moments(destination, labels, manifest['last_day'])
    write_json(destination / 'analysis_provenance.json', {'release_manifest_sha256': digest})


if __name__ == '__main__':
    main()
