"""Paired bootstrap contrasts and listing-delay summaries of the saved indicators."""
from collections import defaultdict
import csv
from dataclasses import dataclass
from datetime import date
import gzip
import json

import numpy as np

from experiments.cvss_two_tier_gate import SEED as WEEK_SEED
from experiments.decision_chain_executable_inference import DRAW_COUNT, bootstrap_pair_counts, percentile_interval
from experiments.epss_listing_event_study import STRATA, delay_stratum, score_summary, write_rows
from experiments.revision_inputs import OUTPUT
from experiments.revision_replay import DESIGNS
from experiments.tie_and_scorer_sensitivity import CONTROLS, SCORED, SEEDS
from vulnasof.evaluation.bootstrap import paired_interval

RULES = ('newest', 'oldest', 'random')
CONTRASTS = (('CVSS-any', 'EPSS'), ('CVSS-any', 'Two-tier'), ('CVSS-CNA', 'EPSS'),
             ('CVSS-CNA', 'Two-tier'), ('CVSS-NIST', 'EPSS'))
DELAY_POLICIES = ('EPSS', 'Two-tier', 'CVSS-any', 'CVSS-CNA', 'Newest-first')


@dataclass
class Outcomes:
    design: str
    inventories: np.ndarray
    columns: np.ndarray
    hits: dict


def read_outcomes(panel, design):
    """Check identities, dates and row order before pairing the 112 vectors."""
    keys = []
    covered = defaultdict(list)
    with gzip.open(OUTPUT / f'{design}_indicators.csv.gz', 'rt', newline='') as handle:
        reader = csv.reader(handle)
        next(reader)
        first = None
        for inventory, arm, rule, seed, cve, publication, listing, flag in reader:
            key = (arm, rule, int(seed) if seed else None)
            case = (inventory, cve, publication, listing)
            if first is None:
                first = key
            if first == key:
                keys.append(case)
            elif case != keys[len(covered[key])]:
                raise ValueError(f'Misaligned {design} indicators for {key}')
            if flag not in ('0', '1'):
                raise ValueError('Non-binary indicator')
            covered[key].append(int(flag))
    if len(keys) != (6261 if design == 'inventory' else 377) or len(set(keys)) != len(keys):
        raise ValueError(f'Unexpected or duplicate cases for {design}')
    hits = {}
    for key, values in covered.items():
        if len(values) != len(keys):
            raise ValueError(f'Missing {design} outcomes for {key}')
        hits[key] = np.array(values, dtype=np.int64)
    if len(hits) != len(SCORED) * (2 + len(SEEDS)) + len(CONTROLS):
        raise ValueError(f'Incomplete set of {design} arms')
    inventories, cves, publication, listing = zip(*keys, strict=True)
    columns = np.searchsorted(panel.identifiers, cves)
    for i, column in enumerate(columns):
        if (panel.identifiers[column] != cves[i] or panel.published[column] != date.fromisoformat(publication[i]).toordinal()
                or panel.listings[column] != date.fromisoformat(listing[i]).toordinal()):
            raise ValueError(f'Indicator dates or identity disagree for {cves[i]}')
    return Outcomes(design, np.asarray(inventories), columns, hits)


def coverage_row(data, mask, key, tickets, stratum):
    policy, rule, seed = key
    counts = data.hits[key][mask]
    _, owners = np.unique(data.inventories[mask], return_inverse=True)
    covered = np.bincount(owners, weights=counts)
    columns = data.columns[mask]
    return {'design': data.design, 'stratum': stratum, 'arm': policy, 'tie_rule': rule, 'seed': seed,
            'n': len(counts), 'covered': int(counts.sum()), 'coverage': float(counts.mean()),
            'median': float(np.median(covered / np.bincount(owners))) if data.design == 'inventory' else None,
            'distinct': len(np.unique(columns)), 'distinct_covered': len(np.unique(columns[counts == 1])),
            'tie_share': tickets[data.design, *key] if stratum == 'all' else None}


def group_seeds(rows):
    grouped = defaultdict(list)
    for row in rows:
        grouped[row['design'], row['stratum'], row['arm'], row['tie_rule']].append(row)
    summary = []
    for group in grouped.values():
        first = group[0]
        row = {}
        for field in ('design', 'stratum', 'arm', 'tie_rule', 'n', 'distinct'):
            row[field] = first[field]
        for field in ('covered', 'coverage', 'median', 'distinct_covered', 'tie_share'):
            values = []
            for entry in group:
                if entry[field] is not None:
                    values.append(entry[field])
            row[field] = float(np.mean(values)) if values else None
            row[field + '_min'] = min(values) if len(values) > 1 else None
            row[field + '_max'] = max(values) if len(values) > 1 else None
        summary.append(row)
    return summary


def scaled_hits(hits, policy, rule):
    """Preserve integer counts for exact zeros in the seed-mean contrasts."""
    if rule != 'random':
        return hits[policy, rule, None], 1
    total = np.zeros_like(hits[policy, rule, 0])
    for seed in SEEDS:
        total += hits[policy, rule, seed]
    return total, len(SEEDS)


class InventoryBootstrap:
    def __init__(self, inventories, mask, published):
        # All 200 sampled inventories remain in the draw, including empty strata.
        names, indices = np.unique(inventories, return_inverse=True)
        weeks, positions = np.unique((published - 1) // 7, return_inverse=True)
        self.cells = indices[mask], positions
        self.pairs = np.zeros((len(names), len(weeks)), dtype=np.int64)
        np.add.at(self.pairs, self.cells, 1)
        self.sizes = bootstrap_pair_counts(self.pairs)
        if np.any(self.sizes == 0):
            raise ValueError('Bootstrap draw with zero pairs')

    def summarize(self, differences, scale):
        counts = np.zeros_like(self.pairs)
        np.add.at(counts, self.cells, differences)
        raw = counts.sum(axis=1)
        total = self.pairs.sum(axis=1)
        eligible = total > 0
        changes = raw[eligible]
        lower, upper = percentile_interval(bootstrap_pair_counts(counts) / (self.sizes * scale))
        return {'difference': float(differences.sum() / (len(differences) * scale)),
                'lower': lower, 'upper': upper, 'paired_median': float(np.median(changes / (scale * total[eligible]))),
                'positive': int(np.count_nonzero(changes > 0)), 'zero': int(np.count_nonzero(changes == 0)),
                'negative': int(np.count_nonzero(changes < 0))}


def comparisons(data, mask, stratum, published):
    rows = []
    bootstrap = None
    if data.design == 'inventory':
        bootstrap = InventoryBootstrap(data.inventories, mask, published)
    for rule in RULES:
        for left, right in CONTRASTS if stratum == 'all' else CONTRASTS[:1]:
            a, scale = scaled_hits(data.hits, left, rule)
            b, _ = scaled_hits(data.hits, right, rule)
            delta = (a - b)[mask]
            if bootstrap:
                result = bootstrap.summarize(delta, scale)
            else:
                point, lower, upper, _ = paired_interval(delta / scale, np.ones(len(delta), dtype=bool),
                                                         published, 'coverage', 'week', DRAW_COUNT, WEEK_SEED)
                result = {'difference': point, 'lower': lower, 'upper': upper, 'paired_median': None,
                          'positive': None, 'zero': None, 'negative': None}
            rows.append({'design': data.design, 'stratum': stratum, 'tie_rule': rule,
                         'left': left, 'right': right, 'n': len(delta), **result})
    return rows


def score_rows(panel, data, columns, stratum):
    rows = []
    samples = [(data.design + '_cves', np.unique(columns))]
    if data.design == 'inventory':
        samples.append(('inventory_pairs', columns))
    for unit, sample in samples:
        for moment, days in (('publication', panel.published[sample]), ('pre_listing', panel.listings[sample] - 1)):
            summary = score_summary(panel.lookup(sample, days))
            rows.append({'stratum': stratum, 'unit': unit, 'moment': moment, 'n': len(sample),
                         'scored': summary['scored'], 'share': summary['scored_share'], 'median': summary['median']})
    return rows


def gate_and_signs(contrasts):
    lookup = {}
    for row in contrasts:
        lookup[row['design'], row['stratum'], row['tie_rule'], row['left'], row['right']] = row
    criteria = []
    for number, (stratum, left) in enumerate((('all', 'CVSS-any'), ('all', 'CVSS-CNA'), (STRATA[0], 'CVSS-any')), 1):
        cells = []
        for rule in ('oldest', 'random'):
            row = lookup['inventory', stratum, rule, left, 'EPSS']
            cells.append({**row, 'pass': row['difference'] > 0 and row['lower'] > 0})
        criteria.append({'number': number, 'cells': cells, 'pass': all(cell['pass'] for cell in cells)})
    signs = []
    for rule in RULES:
        for left in ('CVSS-any', 'CVSS-CNA'):
            a = lookup['inventory', 'all', rule, left, 'Two-tier']['difference']
            b = lookup['catalogue', 'all', rule, left, 'Two-tier']['difference']
            sign = 'same' if np.sign(a) == np.sign(b) else 'opposite' if a * b < 0 else 'one zero'
            signs.append({'tie_rule': rule, 'policy': left, 'inventory': a, 'catalogue': b, 'sign': sign})
    return {'branch': 'A' if all(item['pass'] for item in criteria) else 'B', 'criteria': criteria, 'signs': signs}


def analyze(panel):
    tickets = {}
    for row in json.loads((OUTPUT / 'tickets.json').read_text()):
        tickets[row['design'], row['arm'], row['tie_rule'], row['seed']] = row['share']
    coverage = []
    contrasts = []
    scores = []
    for design in DESIGNS:
        data = read_outcomes(panel, design)
        labels = []
        for col in data.columns:
            labels.append(delay_stratum(panel.listings[col] - panel.published[col]))
        for stratum in ('all', *STRATA):
            mask = np.ones(len(labels), dtype=bool) if stratum == 'all' else np.asarray(labels) == stratum
            columns = data.columns[mask]
            if stratum != 'all':
                scores.extend(score_rows(panel, data, columns, stratum))
            for key in data.hits:
                if stratum == 'all' or key[0] in DELAY_POLICIES:
                    coverage.append(coverage_row(data, mask, key, tickets, stratum))
            contrasts.extend(comparisons(data, mask, stratum, panel.published[columns]))
    summary = group_seeds(coverage)
    gate = gate_and_signs(contrasts)
    write_rows(OUTPUT / 'coverage_by_seed.csv', coverage)
    write_rows(OUTPUT / 'coverage.csv', summary)
    write_rows(OUTPUT / 'contrasts.csv', contrasts)
    write_rows(OUTPUT / 'delay_scores.csv', scores)
    return {'gate': gate, 'coverage': summary, 'contrasts': contrasts, 'scores': scores}
