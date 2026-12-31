"""Count KEV CVEs whose first public exploitation evidence predates the CVE's publication.

Definitions, fixed before any count was read:
- Cohort: CVEs listed in KEV by the release cutoff and not terminally rejected, grouped by
  NVD publication year (the catalogue's publication day).
- Evidence day: the earliest of the four non-KEV evidence sources in the release
  (CISA ADP `active`, MSRC Exploited, Project Zero, inthewild exploitation reports).
  KEV listing itself is not evidence here.
- Prepublication: evidence day strictly before the reference day. Lead = reference day
  minus evidence day, in days. The primary reference is NVD publication; the secondary
  is the CVE Program record's publication day where the release knows it.
"""
import argparse
import csv
from datetime import date
import json
from pathlib import Path

import numpy as np

from experiments.extraction.run_extraction import iter_jsonl
from vulnasof.signals.files import verify_release, write_json

EVIDENCE_SOURCES = ('adp_active', 'msrc', 'project_zero', 'inthewild')
RELEASE_DIGEST = '5ce7cbc072b22ece81e10103c16374972a155083c29d4d0efe46eba4e4fa2783'


def ordinal(iso_day):
    return None if iso_day is None else date.fromisoformat(iso_day).toordinal()


def earliest_evidence(label):
    """Return (day, sources tied at that day) over the four evidence sources, or (None, ())."""
    days = {}
    for source in EVIDENCE_SOURCES:
        day = ordinal(label[source])
        if day is not None:
            days[source] = day
    if not days:
        return None, ()
    first = min(days.values())
    tied = []
    for source in EVIDENCE_SOURCES:
        if days.get(source) == first:
            tied.append(source)
    return first, tuple(tied)


def kev_cases(labels, published, record_published, rejected):
    """Yield one case per KEV CVE: year, reference days, evidence day and per-source days."""
    for column, label in enumerate(labels):
        if label['kev'] is None or rejected[column]:
            continue
        evidence_day, tied = earliest_evidence(label)
        source_days = {}
        for source in EVIDENCE_SOURCES:
            source_days[source] = ordinal(label[source])
        yield {'cve': label['cve'], 'year': date.fromordinal(int(published[column])).year,
               'nvd_published': int(published[column]), 'record_published': record_published[column],
               'kev_day': ordinal(label['kev']), 'evidence_day': evidence_day, 'evidence_sources': tied,
               'source_days': source_days}


def quartiles(leads):
    if not leads:
        return None
    q25, median, q75 = np.percentile(leads, (25, 50, 75))
    return [float(q25), float(median), float(q75)]


def summarise(cases, reference):
    """Summarise prepublication evidence against `reference` ('nvd_published' or 'record_published')."""
    leads = []
    by_source = dict.fromkeys(EVIDENCE_SOURCES, 0)
    with_reference = 0
    for case in cases:
        reference_day = case[reference]
        if reference_day is None:
            continue
        with_reference += 1
        if case['evidence_day'] is not None and case['evidence_day'] < reference_day:
            leads.append(reference_day - case['evidence_day'])
        for source, day in case['source_days'].items():
            if day is not None and day < reference_day:
                by_source[source] += 1
    one_day = sum(1 for lead in leads if lead == 1)
    return {'kev_n': with_reference, 'prepublication_n': len(leads),
            'share': len(leads) / with_reference if with_reference else None,
            'lead_quartiles_days': quartiles(leads), 'lead_of_one_day_n': one_day,
            'prepublication_by_source': by_source}


def summarise_by_year(cases, reference, years):
    rows = {}
    for year in years:
        year_cases = []
        for case in cases:
            if case['year'] == year:
                year_cases.append(case)
        rows[str(year)] = summarise(year_cases, reference)
    rows['all_years'] = summarise(cases, reference)
    return rows


def read_inputs(release):
    manifest, _ = verify_release(release, RELEASE_DIGEST)
    with np.load(release / 'catalog.npz', allow_pickle=False) as catalog:
        identifiers = catalog['identifiers']
        published = catalog['published']
    rejected = np.load(release / 'rejections.npy', allow_pickle=False) != 0
    labels = list(iter_jsonl(release / 'extended_labels.jsonl'))
    if len(labels) != len(identifiers) or any(label['cve'] != cve for label, cve in zip(labels, identifiers)):
        raise ValueError('Extended labels are not aligned with the catalogue')
    record_published = [None] * len(identifiers)
    for column, _rule, _first_day, record_day, _commit in iter_jsonl(release / 'affected_history_rules.jsonl'):
        record_published[column] = record_day
    return manifest, labels, published, record_published, rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path, default=Path('results/exploit_code/release'))
    parser.add_argument('--destination', type=Path, default=Path('results/kev_prepublication_evidence'))
    arguments = parser.parse_args()
    arguments.destination.mkdir(parents=True, exist_ok=False)
    manifest, labels, published, record_published, rejected = read_inputs(arguments.release)
    cases = list(kev_cases(labels, published, record_published, rejected))
    years = range(2021, date.fromordinal(manifest['last_day']).year + 1)
    summary = {'release_manifest_sha256': RELEASE_DIGEST, 'evidence_sources': EVIDENCE_SOURCES,
               'nvd_publication': summarise_by_year(cases, 'nvd_published', years),
               'record_publication': summarise_by_year(cases, 'record_published', years)}
    write_json(arguments.destination / 'summary.json', summary)
    with (arguments.destination / 'prepublication_cases.csv').open('w', newline='') as handle:
        writer = csv.writer(handle)
        writer.writerow(('cve', 'nvd_publication_year', 'nvd_published', 'record_published', 'evidence_day',
                         'evidence_sources', 'kev_day', 'lead_vs_nvd_days'))
        for case in cases:
            if case['evidence_day'] is not None and case['evidence_day'] < case['nvd_published']:
                record_day = case['record_published']
                writer.writerow((case['cve'], case['year'], date.fromordinal(case['nvd_published']),
                                 date.fromordinal(record_day) if record_day else '',
                                 date.fromordinal(case['evidence_day']), '+'.join(case['evidence_sources']),
                                 date.fromordinal(case['kev_day']), case['nvd_published'] - case['evidence_day']))
    print(json.dumps(summary['nvd_publication'], indent=1))


if __name__ == '__main__':
    main()
