"""Shared offline stage-4 paths, serialization and score diagnostics."""
from datetime import date
from itertools import combinations
import csv
import json
from pathlib import Path

import numpy as np
import pandas as pd

from vulnasof.reevaluation.measures import paired_intervals, publication_week_samples, selection_counts, threshold_selection
from vulnasof.signals.files import sha256_file, write_json

RELEASE = Path('results/epss/release')
DESTINATION = Path('results/epss/stage4')
ARCHIVE = Path('results/stage4')
EXTERNAL = Path('inputs/raw')
EVIDENCE_NOTE = ('CISA ADP active dates mostly copy or reflect the KEV listing (same day or later); '
                 'for the 2025–2026 publication cohorts the earliest public evidence is essentially the KEV listing. '
                 'Timing supports this inference, not independent corroboration. '
                 'inthewild and Project Zero archives stop at 2024-12-30.')


def ordinal(day):
    return date.fromisoformat(day).toordinal()


def iso(day):
    return date.fromordinal(int(day)).isoformat() if day else None


def write_rows(name, rows):
    write_json(DESTINATION / (name + '.json'), rows)
    if rows:
        with (DESTINATION / (name + '.csv')).open('w', newline='') as handle:
            writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)


def pin_source(path, provenance):
    checksum = sha256_file(path)
    provenance[str(path)] = {'sha256': checksum, 'bytes': path.stat().st_size}
    return checksum


def evaluate_methods(methods, positives, published, context, comparisons):
    rows = []
    for method, selected in methods.items():
        rows.append(dict(context, method=method, **selection_counts(selected, positives)))
    intervals = []
    week_samples = publication_week_samples(published)
    for first, second in comparisons:
        intervals.append(dict(context, first=first, second=second,
                              interval=paired_intervals(published, positives, methods[first], methods[second], week_samples=week_samples)))
    return rows, intervals


def score_diagnostics(scores):
    """Pairwise complete-case Spearman and binary high-priority kappa.

    EPSS high = >=.1; CVSS high = >=7. These fixed diagnostic cuts are not
    claimed to recover the paper's unavailable triage conversion rules.
    """
    diagnostics = []
    for first, second in combinations(scores, 2):
        paired = (scores[first] >= 0) & (scores[second] >= 0)
        first_scores = scores[first][paired]
        second_scores = scores[second][paired]
        correlation = pd.Series(first_scores).corr(pd.Series(second_scores), method='spearman') if len(first_scores) > 1 else None
        first_high = threshold_selection(first_scores, .1 if first == 'epss' else 7)
        second_high = threshold_selection(second_scores, .1 if second == 'epss' else 7)
        count = len(first_scores)
        agreement = float(np.mean(first_high == second_high)) if count else None
        expected = float(first_high.mean() * second_high.mean() + (1 - first_high.mean()) * (1 - second_high.mean())) if count else None
        kappa = (agreement - expected) / (1 - expected) if count and expected < 1 else None
        diagnostics.append({'first': first, 'second': second, 'paired': count,
                            'spearman': float(correlation) if correlation is not None and np.isfinite(correlation) else None,
                            'kappa': kappa, 'binary_agree': int((first_high == second_high).sum())})
    return diagnostics
