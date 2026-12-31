"""Reproduce saved paired intervals and Holm families from retained schedules."""
from datetime import date
import csv

import numpy as np

from vulnasof.evaluation.bootstrap import holm_adjust, paired_interval


def cohort_mask(published, first_day, cohort):
    selected = published >= first_day
    if cohort == 'development':
        selected &= published < date(2024, 1, 1).toordinal()
    elif cohort == 'holdout':
        selected &= published >= date(2024, 1, 1).toordinal()
    elif cohort != 'pooled':
        year = int(cohort)
        selected &= (published >= date(year, 1, 1).toordinal()) & (published < date(year + 1, 1, 1).toordinal())
    return selected


def verify_statistics(reader, archive, destination):
    """Recalculate all coverage contrasts and verify each six-test Holm family."""
    with (destination / 'contrasts.csv').open() as handle:
        rows = list(csv.DictReader(handle))
    published = reader.catalog['published']
    labels = reader.listings
    labelled = (published + 60 <= reader.manifest['last_day']) & (labels > 0) & (labels >= published) & (labels <= published + 60)
    addressable = labels > published
    preempted = {}
    for policy, fraction, schedule in zip(archive['policies'], archive['fractions'], archive['remediation_days'], strict=True):
        preempted[(str(policy), float(fraction))] = (schedule > 0) & (schedule < labels) & addressable
    families = {}
    for row in rows:
        capacity = float(row['capacity'])
        selected = labelled & cohort_mask(published, reader.manifest['first_day'], row['cohort'])
        differences = preempted[(row['first'], capacity)][selected].astype(float) - preempted[(row['second'], capacity)][selected]
        statistics = paired_interval(differences, addressable[selected], published[selected], 'coverage', 'week', 10000, 20261122)
        expected = []
        for field in ('difference', 'lower_95', 'upper_95', 'p_value'):
            expected.append(float(row[field]))
        np.testing.assert_array_equal(statistics, expected)
        key = capacity, row['cohort']
        if key not in families:
            families[key] = []
        families[key].append(row)
    for family in families.values():
        if len(family) != 6:
            raise ValueError('Wrong Holm family size')
        probabilities = []
        adjusted = []
        for row in family:
            probabilities.append(float(row['p_value']))
            adjusted.append(float(row['holm_p_value']))
        np.testing.assert_array_equal(holm_adjust(probabilities), adjusted)
    return {'paired_intervals_reproduced': len(rows), 'holm_families_verified': len(families)}
