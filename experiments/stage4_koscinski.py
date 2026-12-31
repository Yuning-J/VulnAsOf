"""Microsoft cohort and KEV pre-listing score reevaluations."""
from datetime import date
import csv
import gzip
import json

import numpy as np

from experiments.stage4_common import DESTINATION, EXTERNAL, evaluate_methods, iso, ordinal, pin_source, score_diagnostics, write_rows
from vulnasof.reevaluation.cohorts import microsoft_cohort
from vulnasof.reevaluation.measures import threshold_selection
from vulnasof.signals.files import write_json


def run_microsoft(reader, lookup, labels, provenance):
    documents = {}
    for number, name in ((4, 'Apr'), (5, 'May'), (6, 'Jun'), (7, 'Jul')):
        path = EXTERNAL / 'msrc_cvrf/documents' / f'2024-{name}.json'
        pin_source(path, provenance)
        documents[f'2024-{number:02}'] = json.loads(path.read_text())
    cohort = microsoft_cohort(documents)
    identifier_values = []
    patch_values = []
    for row in cohort:
        identifier_values.append(row['cve'])
        patch_values.append(row['patch_day'])
    identifiers = np.array(identifier_values)
    columns = np.searchsorted(reader.catalog['identifiers'], identifiers)
    found = columns < len(reader.listings)
    found[found] &= reader.catalog['identifiers'][columns[found]] == identifiers[found]
    patch_days = np.array(patch_values)
    publication_days = np.zeros(len(cohort), dtype=int)
    publication_days[found] = reader.catalog['published'][columns[found]]
    if not found.all():
        raise ValueError('Microsoft CVE absent from release; publication-week inference unavailable')
    # v1 submission is an upper bound on the paper's possible catalogue, not a known acquisition date.
    paper_cutoff = ordinal('2025-08-19')
    kev = np.zeros(len(cohort), dtype=int)
    evidence = kev.copy()
    kev[found] = labels['kev'][columns[found]]
    evidence[found] = labels['extended_evidence_all'][columns[found]]
    paper_kev = (kev > 0) & (kev <= paper_cutoff)
    raw_path = EXTERNAL / 'epss_daily/epss_scores-2024-07-09.csv.gz'
    pin_source(raw_path, provenance)
    raw_scores = {}
    with gzip.open(raw_path, 'rt') as handle:
        for row in csv.DictReader(line for line in handle if not line.startswith('#')):
            raw_scores[row['cve']] = float(row['epss'])
    fixed_values = []
    for identifier in identifiers:
        fixed_values.append(raw_scores.get(identifier, -1))
    fixed_epss = np.array(fixed_values)
    detail = []
    metrics = []
    intervals = []
    for mode, days in (('reproduced', np.full(len(cohort), ordinal('2024-07-09'))),
                       ('patch_day', patch_days), ('patch_plus30', patch_days + 30)):
        epss = np.full(len(cohort), -1.0)
        cvss = np.full((len(cohort), 4), -1.0)
        epss[found] = lookup.epss(columns[found], days[found])
        cvss[found] = lookup.cvss(columns[found], days[found])
        if mode == 'reproduced':
            epss = fixed_epss
            # Original CVSS collection dates are absent. This upper-bound view
            # avoids claiming the current CVRF download was available in 2024.
            cvss[found] = lookup.cvss(columns[found], np.full(found.sum(), paper_cutoff))
        for position, entry in enumerate(cohort):
            detail.append(dict(entry, mode=mode, decision_day=iso(days[position]), nvd_publication_day=int(publication_days[position]), in_release=bool(found[position]),
                               epss=float(epss[position]), nist=float(cvss[position, 0]), cna=float(cvss[position, 1]),
                               any_cvss=float(cvss[position, 3]), kev=iso(kev[position]), evidence=iso(evidence[position]),
                               paper_kev=bool(paper_kev[position])))
        summary = {'mode': mode, 'cohort': len(cohort), 'in_release': int(found.sum()),
                   'scored': int((epss >= 0).sum()), 'unscored': int((epss < 0).sum()),
                   'paper_kev': int(paper_kev.sum()), 'kev_low_scored': int((paper_kev & (epss >= 0) & (epss < .1)).sum()),
                   'kev_unscored': int((paper_kev & (epss < 0)).sum()),
                   'correlations': score_diagnostics({'epss': epss, 'nist': cvss[:, 0], 'cna': cvss[:, 1]})}
        for label_name, label_days in (('kev', kev), ('extended', evidence)):
            # Keep paper KEV membership as the headline, and also report
            # addressable positives at each real decision horizon.
            positives = (label_days > days) & (label_days <= paper_cutoff)
            methods = {'epss_ge_0.1': threshold_selection(epss, .1),
                       'cvss_any_ge_7': threshold_selection(cvss[:, 3], 7)}
            cells, paired = evaluate_methods(methods, positives, publication_days,
                {'mode': mode, 'label': label_name}, [('epss_ge_0.1', 'cvss_any_ge_7')])
            metrics.extend(cells)
            intervals.extend(paired)
        write_json(DESTINATION / f'A_{mode}_summary.json', summary)
    write_rows('A_microsoft_cves', detail)
    write_rows('A_thresholds', metrics)
    write_json(DESTINATION / 'A_intervals.json', intervals)
    flow = {'raw_union': len(cohort), 'published_paper_n': 600, 'paper_cutoff_upper_bound': iso(paper_cutoff),
            'initial_before_patch': sum(row['initial_revision'] is not None and row['initial_revision'] < row['patch_day'] for row in cohort),
            'initial_on_patch': sum(row['initial_revision'] == row['patch_day'] for row in cohort),
            'initial_after_patch': sum(row['initial_revision'] is not None and row['initial_revision'] > row['patch_day'] for row in cohort),
            'initial_missing': sum(row['initial_revision'] is None for row in cohort)}
    write_json(DESTINATION / 'A_cohort_flow.json', flow)


def monthly_days():
    days = []
    for year in range(2021, 2025):
        for month in range(1, 13):
            if year == 2021 and month < 5:
                continue
            days.append(date(year, month, 1).toordinal())
    return np.array(days)


def run_kev_history(reader, lookup, labels):
    end = ordinal('2024-12-31')
    columns = np.flatnonzero((labels['kev'] > 0) & (labels['kev'] <= end))
    sample_days = monthly_days()
    details = []
    summaries = []
    for variant in ('monthly_kev', 'daily_pre_kev', 'daily_pre_evidence'):
        counts = {'variant': variant, 'population': len(columns), 'unscored': 0, 'above_0.5': 0, 'above_0.9': 0,
                  'outside_archive': 0, 'observations': 0}
        for column in columns:
            label_day = int(labels['extended_evidence_all'][column] if variant == 'daily_pre_evidence' else labels['kev'][column])
            days = sample_days[sample_days < label_day] if variant == 'monthly_kev' else np.array([label_day - 1])
            days = days[(days >= reader.manifest['first_day']) & (days <= reader.manifest['last_day'])]
            scores = lookup.epss(np.full(len(days), column), days) if len(days) else np.array([])
            scored = scores[scores >= 0]
            maximum = float(scored.max()) if len(scored) else -1.0
            counts['outside_archive'] += not len(days)
            counts['unscored'] += not len(scored)
            counts['above_0.5'] += maximum > .5
            counts['above_0.9'] += maximum > .9
            counts['observations'] += len(scored)
            details.append({'variant': variant, 'cve': str(reader.catalog['identifiers'][column]), 'label_day': iso(label_day),
                            'observed_days': len(scored), 'max_or_last_epss': maximum, 'outside_archive': not len(days)})
        summaries.append(counts)
    write_rows('A_kev_history', summaries)
    write_rows('A_kev_history_cves', details)
