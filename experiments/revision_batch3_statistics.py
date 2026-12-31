"""Paired candidate comparisons and tests of variation in recall across decision dates."""
from collections import Counter
import csv
from datetime import date
import gzip
from time import perf_counter

import numpy as np

from experiments.decision_chain_inputs import LAST
from experiments.revision_batch3_inputs import OUTPUT, RESULTS, fingerprints
from experiments.stage3_paired_evaluation import DRAWS, MODEL_RUN, SEED, contrast_row
from experiments.stage3_strict_post_release import BOUNDARIES, product_set, read_scored_records
from vulnasof.signals.files import write_csv, write_json

AUDIT = MODEL_RUN / 'per_cve_audit.jsonl.gz'
DATES = RESULTS / 'review_figures_v4/fig_epss_dates.csv'
EXPECTED_CONTRASTS = {
    'KEV 2023–2026': (720, 6.4, 4.0, 8.8, 12.0, 8.1, 15.8),
    'After release': (9675, 1.2, 0.6, 1.8, 0.3, -0.6, 1.1),
    'KEV after release': (56, 12.5, 3.6, 21.4, 0.4, -12.5, 13.8),
}
SIMULATIONS = 100_000
SIMULATION_SEED = 20261219


def paired_candidates(records):
    patterns = {}
    for label in EXPECTED_CONTRASTS:
        patterns[label] = Counter()
    seen = set()
    for record in records:
        day = record['day']
        if day > LAST or record['cve'] in seen:
            raise ValueError('Late or duplicate audit record')
        seen.add(record['cve'])
        truth = product_set(record['truth'])
        model = product_set(record['predictions']['llm-select'])
        first = product_set(record['predictions']['candidate-top1'])
        if len(truth) != record['truth_count'] or len(first) > 1:
            raise ValueError('Invalid product counts')
        pair = len(model & truth), len(model), len(first & truth), len(first)
        if record['kev'] and day >= date(2023, 1, 1).toordinal():
            patterns['KEV 2023–2026'][pair] += 1
        if day >= BOUNDARIES['after_release_day']:
            patterns['After release'][pair] += 1
            if record['kev']:
                patterns['KEV after release'][pair] += 1
    return patterns


def analyze_candidates():
    start = perf_counter()
    destination = OUTPUT / 'B4'
    destination.mkdir()
    pins = fingerprints(AUDIT)
    with gzip.open(AUDIT, 'rt') as handle:
        patterns = paired_candidates(read_scored_records(handle))
    rows = []
    for label, counts in patterns.items():
        rows.append(contrast_row(label, 'all', counts))
    write_csv(destination / 'contrasts.csv', ('cohort', 'year', 'n', 'both', 'only_first', 'only_model', 'neither',
              'matched', 'matched_lo', 'matched_hi', 'precision', 'precision_lo', 'precision_hi', 'precision_draws'), rows)
    write_json(destination / 'summary.json', {'inputs': pins, 'draws': DRAWS, 'seed': SEED,
                                              'first_day': str(date.fromordinal(BOUNDARIES['after_release_day'])),
                                              'seconds': perf_counter() - start})


def pearson_statistic(positives, captured):
    """Fit the pooled share in each table and sum both Pearson cell contributions per row."""
    rate = captured.sum(axis=-1, keepdims=True) / positives.sum()
    variance = positives * rate * (1 - rate)
    squared = (captured - positives * rate) ** 2
    return np.divide(squared, variance, out=np.zeros_like(squared), where=variance > 0).sum(axis=-1)


def dispersion(label, rows):
    _, totals, hits = zip(*rows, strict=True)
    positives = np.asarray(totals, dtype=np.int64)
    captured = np.asarray(hits, dtype=np.int64)
    rate = captured.sum() / positives.sum()
    observed = pearson_statistic(positives, captured)
    generator = np.random.default_rng(SIMULATION_SEED)
    simulated = generator.binomial(positives, rate, size=(SIMULATIONS, len(rows)))
    extreme = int(np.count_nonzero(pearson_statistic(positives, simulated) >= observed))
    shares = captured / positives
    return (label, len(rows), int(positives.sum()), int(captured.sum()), rate, observed, extreme,
            (1 + extreme) / (1 + SIMULATIONS), shares.min(), shares.max())


def disjoint_windows(rows):
    """Drop the earlier date of each overlapping pair in the original chronological sequence."""
    retained = []
    dropped = []
    for earlier, later in zip(rows, rows[1:]):
        gap = (later[0] - earlier[0]).days
        if gap <= 0:
            raise ValueError('Decision dates must be strictly increasing')
        if gap < 30:
            dropped.append({'earlier': str(earlier[0]), 'later': str(later[0]), 'overlap_days': 30 - gap})
        else:
            retained.append(earlier)
    retained.append(rows[-1])
    return retained, dropped


def analyze_dispersion():
    start = perf_counter()
    destination = OUTPUT / 'B5'
    destination.mkdir()
    pins = fingerprints(DATES)
    rows = []
    large = []
    with DATES.open(newline='') as handle:
        for row in csv.DictReader(handle):
            day = date.fromisoformat(row['decision_date'])
            n, k = int(row['positives']), int(row['captured'])
            if day.toordinal() + 30 > LAST or not 0 <= k <= n or not n or k / n != float(row['coverage']):
                raise ValueError(f'Invalid date or counts for {day}')
            rows.append((day, n, k))
            if n >= 10:
                large.append(rows[-1])
    if (len(rows), len(large)) != (43, 22):
        raise ValueError('Decision-date sample differs from the specified design')
    retained, dropped = disjoint_windows(rows)
    results = []
    for label, sample in (('All dates', rows), ('At least 10 positives', large), ('Nonoverlapping windows', retained)):
        results.append(dispersion(label, sample))
    write_csv(destination / 'dispersion.csv', ('sample', 'dates', 'positives', 'captured', 'rate', 'pearson',
              'exceedances', 'p', 'minimum', 'maximum'), results)
    write_json(destination / 'summary.json', {'inputs': pins, 'draws': SIMULATIONS, 'seed': SIMULATION_SEED,
                                              'dropped': dropped, 'seconds': perf_counter() - start})
