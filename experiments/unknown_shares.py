"""Share of CVEs whose state is unknown, by field, publication year and moment.

A dated fact file marks an unrecoverable state with null; CVSS marks the days
before the CVE's trust day as unknown (cvss_trust.npz). Moments are the
publication day and 30 days after it; a CVE whose 30-day point falls after the
release's last day is left out of that moment.
"""
import argparse
import datetime
import json
from pathlib import Path

import numpy as np

from experiments.check_products import point_groups
from vulnasof.signals.files import sha256_file, write_csv, write_json

YEARS = (2021, 2022, 2023, 2024, 2025, 2026)
FACT_FILES = (('nvd_configuration', 'configurations.jsonl'), ('cna_adp_products', 'affected_products.jsonl'),
              ('cwe', 'cwes.jsonl'), ('description', 'descriptions.jsonl'))
MOMENTS = (('publication', 0), ('day_30', 30))
COHORTS = ('all', 'kev')


def is_unknown(points, day):
    """Return whether the dated state on a day is unknown (null or before the first point)."""
    state = None
    for point_day, value in points:
        if point_day > day:
            break
        state = value
    return state is None


def empty_table(fields):
    table = {}
    for cohort in COHORTS:
        for year in YEARS:
            for field in fields:
                for moment, _ in MOMENTS:
                    table[(cohort, year, field, moment)] = [0, 0]
    return table


def record(table, cohorts, year, field, moment, unknown):
    for cohort in cohorts:
        cell = table[(cohort, year, field, moment)]
        cell[0] += 1
        if unknown:
            cell[1] += 1


def cohorts_of(column, listed):
    if listed[column] > 0:
        return ('all', 'kev')
    return ('all',)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('release', type=Path)
    parser.add_argument('destination', type=Path)
    arguments = parser.parse_args()
    arguments.destination.mkdir(parents=True, exist_ok=False)
    with np.load(arguments.release / 'catalog.npz', allow_pickle=False) as catalog:
        published = catalog['published']
    with np.load(arguments.release / 'cvss_trust.npz', allow_pickle=False) as trust:
        cvss_trust_days = trust['trust_days']
    listed = np.load(arguments.release / 'kev.npy', allow_pickle=False)
    last_day = json.loads((arguments.release / 'manifest.json').read_text())['last_day']
    fields = []
    for field, _ in FACT_FILES:
        fields.append(field)
    fields.append('cvss')
    table = empty_table(fields)
    years = {}
    for column in range(len(published)):
        year = datetime.date.fromordinal(int(published[column])).year
        if year in YEARS:
            years[column] = year
    for field, filename in FACT_FILES:
        for column, points in point_groups(arguments.release / filename):
            if column not in years:
                continue
            for moment, offset in MOMENTS:
                day = int(published[column]) + offset
                if day <= last_day:
                    record(table, cohorts_of(column, listed), years[column], field, moment, is_unknown(points, day))
    for column, year in years.items():
        for moment, offset in MOMENTS:
            day = int(published[column]) + offset
            if day <= last_day:
                record(table, cohorts_of(column, listed), year, 'cvss', moment, day < int(cvss_trust_days[column]))
    rows = []
    for (cohort, year, field, moment), (cves, unknown) in table.items():
        share = unknown / cves if cves else None
        rows.append([cohort, year, field, moment, cves, unknown, share])
    write_csv(arguments.destination / 'unknown_shares.csv',
              ['cohort', 'year', 'field', 'moment', 'cves', 'unknown', 'unknown_share'], rows)
    write_json(arguments.destination / 'summary.json',
               {'release_manifest_sha256': sha256_file(arguments.release / 'manifest.json'), 'last_day': last_day})


if __name__ == '__main__':
    main()
