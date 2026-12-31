"""Days from publication until NVD names a product, for CVEs CISA later listed as exploited.

Two cohorts per publication year:
- every KEV-listed CVE published that year, as in the stage-1b availability table;
- the subset listed strictly after publication whose NVD and CNA/ADP product
  states are both known on the publication day, for the lag figures.
"""
import argparse
from dataclasses import dataclass
import datetime
import statistics
from pathlib import Path

import numpy as np

from experiments.check_affected_history import named_pairs
from experiments.check_products import point_groups
from vulnasof.signals.files import sha256_file, write_csv, write_json

YEARS = (2024, 2025, 2026)
STATES = ('unknown', 'absent', 'named')


@dataclass(frozen=True)
class LagOffsets:
    cve_id: str
    publication_date: str
    publication_year: int
    followup_days: int
    cna_adp_days: int | None
    cna_adp_status: str
    nvd_days: int | None
    nvd_status: str
    kev_days: int


def product_state(value, affected, *, vulnerable_only=False):
    if value is None:
        return 'unknown'
    if named_pairs(value, affected=affected, vulnerable_only=vulnerable_only):
        return 'named'
    return 'absent'


def naming_history(points, affected, publication_day, *, cutoff=None, vulnerable_only=False):
    """Return the publication-day state and the first day the source names a product.

    The state is 'unknown', 'absent' or 'named'. The first named day is None when
    the source never names a product, or when an unknown stretch comes before the
    first named state: the true first day could then lie inside that stretch, so
    the third value, censored, is True. A cutoff limits the search after publication.
    """
    state = 'unknown'
    for day, value in points:
        if day > publication_day:
            break
        state = product_state(value, affected, vulnerable_only=vulnerable_only)
    if state == 'named':
        return state, publication_day, False
    for day, value in points:
        if day <= publication_day:
            continue
        if cutoff is not None and day > cutoff:
            break
        current = product_state(value, affected, vulnerable_only=vulnerable_only)
        if current == 'unknown':
            return state, None, True
        if current == 'named':
            return state, day, False
    return state, None, False


def state_on(points, affected, day):
    state = 'unknown'
    for point_day, value in points:
        if point_day > day:
            break
        state = product_state(value, affected)
    return state


def quartiles(values):
    if len(values) < 2:
        return None
    lower, median, upper = statistics.quantiles(values, n=4, method='inclusive')
    return {'n': len(values), 'q1': lower, 'median': median, 'q3': upper}


def listing_relation(published_day, listed_day):
    if listed_day < published_day:
        return 'before'
    if listed_day == published_day:
        return 'same_day'
    return 'after'


def read_histories(release, cohort):
    """Map each cohort column to its NVD and CNA/ADP point lists."""
    histories = {}
    for source, filename in (('nvd', 'configurations.jsonl'), ('cna', 'affected_products.jsonl')):
        for column, points in point_groups(release / filename):
            if column in cohort:
                histories.setdefault(column, {})[source] = points
    return histories


def lag_exclusion(nvd, cna):
    if nvd[0] == 'unknown' or cna[0] == 'unknown':
        return 'lag_excluded_unknown'
    if nvd[2]:
        return 'lag_censored'
    return None


def offset_status(day, unknown_gap, published):
    if day is not None:
        return day - published, 'observed'
    if unknown_gap:
        return None, 'unknown_gap'
    return None, 'right_censored'


def iter_lag_offsets(cohort, histories, identifiers, published, listed, cutoff):
    """Yield the frozen lag cohort, with the plotted NVD event limited to vulnerable products."""
    for column, year in cohort.items():
        published_day = int(published[column])
        listed_day = int(listed[column])
        if not published_day < listed_day <= cutoff:
            continue
        points = histories[column]
        nvd = naming_history(points['nvd'], False, published_day, cutoff=cutoff)
        cna = naming_history(points['cna'], True, published_day, cutoff=cutoff)
        if lag_exclusion(nvd, cna):
            continue
        vulnerable = naming_history(points['nvd'], False, published_day, cutoff=cutoff, vulnerable_only=True)
        cna_days, cna_status = offset_status(cna[1], cna[2], published_day)
        nvd_days, nvd_status = offset_status(vulnerable[1], vulnerable[2], published_day)
        yield LagOffsets(str(identifiers[column]), datetime.date.fromordinal(published_day).isoformat(), year,
                         cutoff - published_day, cna_days, cna_status, nvd_days, nvd_status,
                         listed_day - published_day)


def summarise_year(year, cohort, histories, published, listed):
    counts = {'year': year, 'kev_cves': 0, 'listed_before': 0, 'listed_same_day': 0, 'listed_after': 0}
    for moment in ('nvd_{}_publication', 'nvd_{}_listing', 'cna_{}_publication'):
        for state in STATES:
            counts[moment.format(state)] = 0
    for name in ('same_day_nvd_named_listing', 'lag_cohort', 'lag_excluded_unknown', 'lag_censored',
                 'nvd_never_named', 'nvd_named_after_listing'):
        counts[name] = 0
    publication_to_nvd = []
    nvd_after_cna = []
    for column, column_year in cohort.items():
        if column_year != year:
            continue
        nvd_points = histories[column]['nvd']
        cna_points = histories[column]['cna']
        published_day = int(published[column])
        listed_day = int(listed[column])
        relation = listing_relation(published_day, listed_day)
        counts['kev_cves'] += 1
        counts['listed_' + relation] += 1
        nvd_publication = state_on(nvd_points, False, published_day)
        cna_publication = state_on(cna_points, True, published_day)
        nvd_listing = state_on(nvd_points, False, max(listed_day, published_day))
        counts[f'nvd_{nvd_publication}_publication'] += 1
        counts[f'cna_{cna_publication}_publication'] += 1
        counts[f'nvd_{nvd_listing}_listing'] += 1
        if relation == 'same_day' and nvd_listing == 'named':
            counts['same_day_nvd_named_listing'] += 1
        if relation != 'after':
            continue
        nvd = naming_history(nvd_points, False, published_day)
        cna = naming_history(cna_points, True, published_day)
        exclusion = lag_exclusion(nvd, cna)
        if exclusion:
            counts[exclusion] += 1
            continue
        _, nvd_day, _ = nvd
        _, cna_day, cna_censored = cna
        counts['lag_cohort'] += 1
        if nvd_day is None:
            counts['nvd_never_named'] += 1
            continue
        publication_to_nvd.append(nvd_day - published_day)
        if nvd_day > listed_day:
            counts['nvd_named_after_listing'] += 1
        if cna_day is not None and not cna_censored:
            nvd_after_cna.append(nvd_day - cna_day)
    return counts, quartiles(publication_to_nvd), quartiles(nvd_after_cna)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('release', type=Path)
    parser.add_argument('destination', type=Path)
    arguments = parser.parse_args()
    arguments.destination.mkdir(parents=True, exist_ok=False)
    with np.load(arguments.release / 'catalog.npz', allow_pickle=False) as catalog:
        published = catalog['published']
    listed = np.load(arguments.release / 'kev.npy', allow_pickle=False)
    cohort = {}
    for column in np.flatnonzero(listed > 0):
        year = datetime.date.fromordinal(int(published[column])).year
        if year in YEARS:
            cohort[int(column)] = year
    histories = read_histories(arguments.release, cohort)
    summary = {'release_manifest_sha256': sha256_file(arguments.release / 'manifest.json'), 'years': []}
    rows = []
    headers = None
    for year in YEARS:
        counts, publication_to_nvd, nvd_after_cna = summarise_year(year, cohort, histories, published, listed)
        summary['years'].append({'counts': counts, 'publication_to_nvd_days': publication_to_nvd,
                                 'nvd_after_cna_days': nvd_after_cna})
        headers = list(counts.keys()) + ['publication_to_nvd_median', 'publication_to_nvd_q3']
        rows.append(list(counts.values()) + [publication_to_nvd['median'], publication_to_nvd['q3']])
    write_csv(arguments.destination / 'product_lag.csv', headers, rows)
    write_json(arguments.destination / 'summary.json', summary)


if __name__ == '__main__':
    main()
