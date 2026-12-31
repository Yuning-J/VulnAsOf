"""Additional prespecified score contrasts and bounded historical sensitivity."""
from collections import Counter
from datetime import date
from itertools import combinations
import json

import numpy as np

from experiments.stage4_common import DESTINATION, ordinal, write_rows
from vulnasof.reevaluation.measures import paired_intervals, relationship_intervals
from vulnasof.signals.files import write_json


def run(reader):
    rows = json.loads((DESTINATION / 'A_microsoft_cves.json').read_text())
    modes = {'reproduced': [], 'patch_day': [], 'patch_plus30': []}
    for row in rows:
        modes[row['mode']].append(row)
    positives = []
    published = []
    selected = {}
    for mode, cves in modes.items():
        flags = []
        for row in cves:
            flags.append(row['epss'] >= .1)
            if mode == 'reproduced':
                positives.append(row['paper_kev'])
                published.append(row['nvd_publication_day'])
        selected[mode] = np.array(flags)
    contrasts = []
    for second in ('patch_day', 'patch_plus30'):
        contrasts.append({'first': 'reproduced', 'second': second,
            'interval': paired_intervals(np.array(published), np.array(positives), selected['reproduced'], selected[second])})
    write_json(DESTINATION / 'A_headline_intervals.json', contrasts)
    relationships = []
    for mode, cves in modes.items():
        for first, second in combinations(('epss', 'nist', 'cna'), 2):
            first_scores = []
            second_scores = []
            published_days = []
            for row in cves:
                if row[first] >= 0 and row[second] >= 0:
                    first_scores.append(row[first])
                    second_scores.append(row[second])
                    published_days.append(row['nvd_publication_day'])
            relationships.append({'mode': mode, 'first': first, 'second': second,
                'interval': relationship_intervals(np.array(first_scores), np.array(second_scores),
                    np.array(published_days), .1 if first == 'epss' else 7, .1 if second == 'epss' else 7)})
    write_json(DESTINATION / 'A_relationship_intervals.json', relationships)
    history = json.loads((DESTINATION / 'A_kev_history_cves.json').read_text())
    # This sensitivity is identified by the publication's stated N, not claimed
    # as an authenticated historical acquisition or used to tune any ranking.
    cutoff = ordinal('2024-12-03')
    variants = {}
    for row in history:
        if row['variant'] not in variants:
            variants[row['variant']] = []
        column = int(np.searchsorted(reader.catalog['identifiers'], row['cve']))
        if reader.listings[column] <= cutoff:
            variants[row['variant']].append(row)
    sensitivity = []
    for variant, cves in variants.items():
        sensitivity.append({'variant': variant, 'population': len(cves), 'kev_cutoff': '2024-12-03',
            'unscored': sum(row['max_or_last_epss'] < 0 for row in cves),
            'above_0.5': sum(row['max_or_last_epss'] > .5 for row in cves),
            'above_0.9': sum(row['max_or_last_epss'] > .9 for row in cves),
            'outside_archive': sum(row['outside_archive'] for row in cves)})
    write_rows('A_kev_countmatched_sensitivity', sensitivity)
    classes = Counter()
    cohort = modes['reproduced']
    for row in cohort:
        if row['initial_revision'] is None:
            classes['initial_missing'] += 1
        elif row['initial_revision'] > row['patch_day']:
            classes['after_patch_' + str(date.fromordinal(row['initial_revision']).year)] += 1
    write_json(DESTINATION / 'A_revision_diagnostics.json', dict(classes))
    history_intervals = []
    aligned = {}
    for row in history:
        aligned.setdefault(row['variant'], []).append(row)
    pub = []
    for row in aligned['monthly_kev']:
        column = int(np.searchsorted(reader.catalog['identifiers'], row['cve']))
        pub.append(reader.catalog['published'][column])
    for threshold in (.5, .9):
        flags = {}
        for variant, cves in aligned.items():
            values = []
            for row in cves:
                values.append(row['max_or_last_epss'] > threshold)
            flags[variant] = np.array(values)
        for first, second in (('daily_pre_kev', 'monthly_kev'), ('daily_pre_evidence', 'daily_pre_kev')):
            history_intervals.append({'threshold': threshold, 'first': first, 'second': second,
                'interval': paired_intervals(np.array(pub), np.ones(len(pub), dtype=bool), flags[first], flags[second])})
    write_json(DESTINATION / 'A_kev_history_intervals.json', history_intervals)
