"""Build label arrays independently of the defender decision view.

Feed-built releases clear every label for terminally rejected CVEs before these
arrays are saved. Such CVEs never contribute to an outcome denominator.
"""
import numpy as np


def build_labels(identifiers, publication_days, listings, reports, patch_dates, first_day, evidence_last_day):
    columns = {}
    for column, identifier in enumerate(identifiers):
        columns[str(identifier)] = column
    kev_days = np.zeros(len(identifiers), dtype=np.int32)
    evidence_days = kev_days.copy()
    evidence_sources = np.full(len(identifiers), '', dtype='<U256')
    non_kev_days = kev_days.copy()
    for identifier, listing_day in listings.items():
        if identifier in columns:
            column = columns[identifier]
            kev_days[column] = listing_day
            if listing_day <= evidence_last_day:
                evidence_days[column] = listing_day
                evidence_sources[column] = 'KEV'
    for identifier, report_day, source in reports + patch_dates:
        if identifier not in columns or report_day > evidence_last_day:
            continue
        column = columns[identifier]
        if not non_kev_days[column] or report_day < non_kev_days[column]:
            non_kev_days[column] = report_day
        if not evidence_days[column] or report_day < evidence_days[column]:
            evidence_days[column] = report_day
            evidence_sources[column] = source
    matched = (publication_days >= first_day) & (kev_days > 0) & (kev_days <= evidence_last_day)
    return {'kev': kev_days, 'kev_same_cohort': np.where(matched, kev_days, 0),
            'earliest_evidence': np.where(matched, evidence_days, 0),
            'evidence_all': evidence_days, 'evidence_sources': evidence_sources,
            'non_kev_reports': np.where(kev_days == 0, non_kev_days, 0)}


def read_labels(directory):
    labels = {}
    with np.load(directory / 'labels.npz', allow_pickle=False) as archive:
        for field in archive.files:
            labels[field] = archive[field]
    return labels
