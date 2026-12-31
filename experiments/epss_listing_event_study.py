"""Publication-gated EPSS scores around KEV listing, from four local release files."""
import csv
from datetime import date
import json
from pathlib import Path

import numpy as np

from experiments.decision_chain_inputs import FIRST, LAST, PUBLICATION_LAST

RELEASE = Path('results/epss/release')
STRATA = ('1–7', '8–30', '>30')


def delay_stratum(delay):
    if delay < 1:
        raise ValueError('Addressable listings must follow publication')
    if delay <= 7:
        return STRATA[0]
    if delay <= 30:
        return STRATA[1]
    return STRATA[2]


def write_rows(path, rows):
    with path.open('x', newline='') as handle:
        writer = csv.DictWriter(handle, list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def iso(day):
    return date.fromordinal(int(day)).isoformat()


class EpssPanel:
    def __init__(self, scores, metadata, identifiers, published, listings):
        self.first = metadata[0]['day']
        self.last = metadata[-1]['day']
        self.scores = scores
        self.identifiers = identifiers
        self.published = published
        self.listings = listings
        self.versions = []
        self.original = []
        self.changes = []
        self.era = []
        for offset, row in enumerate(metadata):
            if row['day'] != self.first + offset:
                raise ValueError('EPSS dates are not continuous')
            version = row['model_version']
            if offset and version != self.versions[-1]:
                self.changes.append({'date': iso(row['day']), 'from': self.versions[-1], 'to': version})
            self.versions.append(version)
            self.era.append(len(self.changes))
            self.original.append(row['day'] == row['source_day'])
        self.versions = np.asarray(self.versions)
        self.era = np.asarray(self.era)
        self.original = np.asarray(self.original)
        if scores.shape != (len(metadata), len(published)) or len(listings) != len(published):
            raise ValueError('Misaligned EPSS inputs')

    def lookup(self, columns, days):
        """A carried file has no observations in the missing day's own file."""
        if np.any(days < self.published[columns]) or np.any(days > self.last) or np.any(days < self.first):
            raise ValueError('EPSS request outside the observable window')
        rows = days - self.first
        return np.where(self.original[rows], self.scores[rows, columns], -1)

    def at_risk(self, columns, tau):
        days = self.listings[columns] + tau
        return columns[(days >= self.published[columns]) & (days <= self.last)]

    def series_row(self, columns, tau):
        risk = self.at_risk(columns, tau)
        listing = self.listings[risk]
        scores = self.lookup(risk, listing + tau)
        crossed = self.era[listing + tau - self.first] != self.era[listing - self.first]
        return {'tau': tau, **score_summary(scores), 'crossed_cves': int(crossed.sum())}

    def cohort(self):
        keep = ((self.published >= FIRST) & (self.published <= PUBLICATION_LAST)
                & (self.listings > self.published) & (self.listings <= self.last))
        return np.flatnonzero(keep)


def read_panel():
    metadata = json.loads((RELEASE / 'epss_metadata.json').read_text())
    if metadata[-1]['day'] != LAST:
        raise ValueError('Incorrect EPSS close')
    with np.load(RELEASE / 'catalog.npz', allow_pickle=False) as data:
        identifiers, published = data['identifiers'], data['published']
    with np.load(RELEASE / 'labels.npz', allow_pickle=False) as data:
        listings = data['kev']
    scores = np.load(RELEASE / 'epss.npy', mmap_mode='r', allow_pickle=False)
    return EpssPanel(scores, metadata, identifiers, published, listings)


def quartiles(values):
    if not len(values):
        return {'q25': None, 'median': None, 'q75': None}
    q25, median, q75 = np.quantile(values.astype(float), (0.25, 0.5, 0.75))
    return {'q25': float(q25), 'median': float(median), 'q75': float(q75)}


def score_summary(scores):
    valid = scores[scores >= 0]
    return {'at_risk': len(scores), 'scored': len(valid), 'scored_share': len(valid) / len(scores) if len(scores) else None,
            **quartiles(valid), 'ge_0.088': float(np.mean(valid >= 0.088)) if len(valid) else None,
            'ge_0.5': float(np.mean(valid >= 0.5)) if len(valid) else None}


def panel_series(panel, columns):
    balanced = columns[(panel.listings[columns] - panel.published[columns] >= 30)
                       & (panel.listings[columns] <= panel.last - 30)]
    series = []
    for sample, members in (('overall', columns), ('balanced', balanced)):
        versions = panel.versions[panel.listings[members] - panel.first]
        for version in ('all', *sorted(set(map(str, versions)))):
            subset = members if version == 'all' else members[versions == version]
            rows = []
            for tau in range(-30, 31):
                rows.append({'sample': sample, 'listing_version': version, **panel.series_row(subset, tau)})
            crosses = any(row['crossed_cves'] for row in rows)
            for row in rows:
                row['series_crosses_change'] = crosses
                series.append(row)
    return series


def paired_changes(panel, columns):
    details = []
    summary = []
    for tau in (7, 30):
        risk = panel.at_risk(columns, tau)
        listing = panel.listings[risk]
        before = panel.lookup(risk, listing - 1)
        after = panel.lookup(risk, listing + tau)
        valid = (before >= 0) & (after >= 0)
        changes = {'all': []}
        for stratum in STRATA:
            changes[stratum] = []
        for index in np.flatnonzero(valid):
            col = risk[index]
            delay = int(listing[index] - panel.published[col])
            stratum = delay_stratum(delay)
            delta = float(after[index]) - float(before[index])
            changes['all'].append(delta)
            changes[stratum].append(delta)
            details.append({'cve': str(panel.identifiers[col]), 'publication': iso(panel.published[col]),
                            'listing': iso(listing[index]), 'stratum': stratum, 'tau': tau,
                            'before': float(before[index]), 'after': float(after[index]), 'change': delta})
        for stratum, values in changes.items():
            differences = np.asarray(values)
            summary.append({'stratum': stratum, 'tau': tau, 'pairs': len(values), **quartiles(differences),
                            'rose': float(np.mean(differences > 0)) if values else None})
    return details, summary


def event_study(panel, output):
    columns = panel.cohort()
    rows = panel_series(panel, columns)
    details, summary = paired_changes(panel, columns)
    write_rows(output / 'event_series.csv', rows)
    write_rows(output / 'paired_changes.csv', details)
    write_rows(output / 'change_summary.csv', summary)
    return {'cohort': len(columns), 'changes': panel.changes, 'series': rows, 'paired': summary}
