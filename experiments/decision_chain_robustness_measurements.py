"""Persist coverage and reconstruct it from the saved CVE-level indicators."""
from collections import Counter, defaultdict
import csv
from datetime import date
import gzip

import numpy as np

from experiments.decision_chain_outcomes import publication_cohorts
from vulnasof.evaluation.outcomes import per_cve_outcomes, summarize_outcomes


INDICATOR_FIELDS = ('family', 'inventory', 'arm', 'cve', 'publication_date', 'publication_week', 'covered')
OUTCOME_FIELDS = ('family', 'inventory', 'arm', 'capacity', 'publication_year', 'addressable', 'preempted', 'coverage')


def publication_week(publication):
    """Return the ordinal of the Monday starting this publication's week."""
    return (publication - 1) // 7 * 7 + 1


def write_measurements(indicators_path, outcomes_path, runs, reader, families, last_day, *, yearly,
                       include_listing=False):
    """Write one binary indicator per addressable CVE and evaluator coverage per cell."""
    published = reader.catalog['published']
    identifiers = reader.catalog['identifiers']
    with gzip.open(indicators_path, 'wt', newline='', compresslevel=3) as indicator_file, \
            outcomes_path.open('w', newline='') as outcomes_file:
        indicators = csv.writer(indicator_file)
        outcomes = csv.writer(outcomes_file)
        fields = INDICATOR_FIELDS + ('listing_date',) if include_listing else INDICATOR_FIELDS
        indicators.writerow(fields)
        outcomes.writerow(OUTCOME_FIELDS)
        for run in runs:
            family, inventory = families[run.inventory]
            publications = published[run.columns]
            labels = reader.listings[run.columns]
            cves = per_cve_outcomes(run.remediation, labels, publications, last_day)
            for position in np.flatnonzero(run.is_affected & cves.addressable):
                publication = int(publications[position])
                indicator = (family, inventory, run.arm.name, identifiers[run.columns[position]],
                             date.fromordinal(publication).isoformat(),
                             date.fromordinal(publication_week(publication)).isoformat(),
                             int(cves.preempted[position]))
                if include_listing:
                    indicator += (date.fromordinal(int(labels[position])).isoformat(),)
                indicators.writerow(indicator)
            cohorts = publication_cohorts(publications, run.is_affected, yearly=yearly)
            for year, cohort in cohorts.items():
                coverage = summarize_outcomes(cves, cohort)
                outcomes.writerow((family, inventory, run.arm.name, run.arm.capacity_pct / 100, year,
                                   coverage['addressable'], coverage['preempted'], coverage['coverage']))


def read_indicators(path, *, maximum_listing_lag=None):
    """Read each inventory-arm CVE once, retaining aligned weeks and years."""
    indicators = defaultdict(dict)
    with gzip.open(path, 'rt', newline='') as handle:
        for row in csv.DictReader(handle):
            key = (row['family'], row['inventory'], row['arm'])
            cve = row['cve']
            publication = date.fromisoformat(row['publication_date'])
            week = date.fromisoformat(row['publication_week']).toordinal()
            if maximum_listing_lag is not None:
                days_to_listing = (date.fromisoformat(row['listing_date']) - publication).days
                if not 0 < days_to_listing <= maximum_listing_lag:
                    continue
            covered = int(row['covered'])
            if cve in indicators[key] or covered not in (0, 1) or week != publication_week(publication.toordinal()):
                raise ValueError(f'Invalid or duplicate indicator for {key}, {cve}')
            indicators[key][cve] = (week, str(publication.year), covered)
    return indicators


def reconstruct_coverage(indicators):
    """Compute preempted and addressable counts overall and within publication years."""
    coverage = {}
    for key, cases in indicators.items():
        denominators = Counter()
        numerators = Counter()
        for _, year, hit in cases.values():
            denominators['all'] += 1
            denominators[year] += 1
            numerators['all'] += hit
            numerators[year] += hit
        for year, denominator in denominators.items():
            numerator = numerators[year]
            coverage[(*key, year)] = (denominator, numerator, numerator / denominator)
    return coverage


def check_outcome_rows(path, coverage, expected, *, archived_family=None, allowed_arms=None,
                       allowed_scenarios=None, allowed_inventories=None):
    """Require one exact count and coverage match per prescribed outcome key."""
    checked = set()
    with path.open(newline='') as handle:
        for row in csv.DictReader(handle):
            if allowed_inventories is not None and row['inventory'] not in allowed_inventories:
                continue
            if allowed_scenarios is not None and row['scenario'] not in allowed_scenarios:
                continue
            if allowed_arms is not None and row['arm'] not in allowed_arms:
                continue
            family = archived_family or row['family']
            key = (family, row['inventory'], row['arm'], row['publication_year'])
            if key in checked or key not in expected:
                raise ValueError(f'Unexpected or duplicate outcome in {path}: {key}')
            actual = coverage.get(key, (0, 0, None))
            saved = (int(row['addressable']), int(row['preempted']),
                     float(row['coverage']) if row['coverage'] else None)
            if actual != saved:
                raise ValueError(f'Indicator coverage differs in {path} for {key}: {actual} != {saved}')
            checked.add(key)
    if checked != expected:
        raise ValueError(f'Missing outcome in {path}: {next(iter(expected - checked))}')
    return len(checked)
