"""External exported-score agreement and fixed-budget publication cohorts."""
from collections import Counter
from datetime import date, datetime
import csv
import json

import numpy as np

from experiments.stage4_common import DESTINATION, EXTERNAL, evaluate_methods, iso, ordinal, pin_source, write_rows
from vulnasof.reevaluation.measures import budget_selection, tie_bounds
from vulnasof.signals.files import sha256_file, write_json


def read_csv(path):
    with path.open() as handle:
        return list(csv.DictReader(handle))


def verify_ancillary(provenance):
    directory = EXTERNAL / 'prior_art/martinuz_anc'
    for line in (directory / 'MANIFEST_SHA256.txt').read_text().splitlines():
        checksum, filename = line.split(maxsplit=1)
        relative = filename.strip().lstrip('*')
        path = directory / relative
        if relative.startswith('/') or '..' in path.relative_to(directory).parts:
            raise ValueError('Unsafe ancillary path')
        if sha256_file(path) != checksum:
            raise ValueError('Ancillary checksum mismatch: ' + str(path))
        pin_source(path, provenance)
    pin_source(directory / 'MANIFEST_SHA256.txt', provenance)
    return directory


def run_agreement(reader, lookup, vectors, ancillary):
    rows = read_csv(ancillary / 'adopted/positives.csv')
    checks = []
    for row in rows:
        checks.append({'cve': row['cve_id'], 'decision_day': row['decision_date'], 'published': row['publication_date'],
                       'external_cvss': float(row['cvss_score']) if row['cvss_score'] not in ('', '__NULL__') else -1,
                       'external_source': row['cvss_source'],
                       'external_version': '' if row['cvss_version'] == 'NONE' else row['cvss_version'], 'external_epss': float(row['epss_score']),
                       'export': 'positives'})
    case = json.loads((ancillary / 'adopted/case_cve_2025_68613.json').read_text())
    for horizon, row in case['horizons'].items():
        checks.append({'cve': case['cve_id'], 'decision_day': row['decision_date'], 'published': case['publication_date'],
                       'external_cvss': row['cvss_base_score'], 'external_source': row['cvss_source_class'],
                       'external_version': '' if row['cvss_version'] == 'NONE' else row['cvss_version'], 'external_epss': row['epss_score'], 'export': 'case_' + horizon})
    counts = Counter()
    for row in checks:
        position = int(np.searchsorted(reader.catalog['identifiers'], row['cve']))
        if position >= len(reader.listings) or reader.catalog['identifiers'][position] != row['cve']:
            row.update(ours_cvss=None, ours_source=None, ours_version=None, ours_epss=None, disagreement='absent_from_release')
            counts['absent_from_release'] += 1
            continue
        day = ordinal(row['decision_day'])
        cvss, source, version, _, vector = vectors.get(position, day)
        epss = float(lookup.epss(np.array([position]), np.array([day]))[0])
        publication_agrees = int(reader.catalog['published'][position]) == ordinal(row['published'])
        same_cvss = abs(cvss - row['external_cvss']) < .00001
        same_epss = abs(epss - row['external_epss']) < 5e-8
        same_source = source == row['external_source']
        disagreements = []
        for name, agrees in (('score', same_cvss), ('source_class', same_source), ('version', version == row['external_version']),
                              ('epss', same_epss), ('publication', publication_agrees)):
            counts[name + '_agree'] += agrees
            if not agrees:
                disagreements.append(name)
        # Max-any is retained to distinguish scorer-choice from clock differences.
        any_score = float(lookup.cvss(np.array([position]), np.array([day]))[0, 3])
        row.update(ours_cvss=cvss, ours_source=source, ours_version=version, ours_epss=epss,
                   ours_any_cvss=any_score, ours_vector=vector, publication_agrees=publication_agrees,
                   disagreement=';'.join(disagreements) or 'none')
        counts['class:' + row['disagreement']] += 1
    write_rows('C_exported_score_agreement', checks)
    # q1 tie export supplies many more CVSS values but no source or EPSS.
    ties = []
    for row in read_csv(ancillary / 'adopted/q1_tie_membership.csv'):
        identifier = row['cve_id']
        position = int(np.searchsorted(reader.catalog['identifiers'], identifier))
        day = ordinal(row['publication_date']) + 30
        found = position < len(reader.listings) and reader.catalog['identifiers'][position] == identifier
        score = vectors.get(position, day)[0] if found else None
        ties.append({'cve': identifier, 'day': iso(day), 'external_score': float(row['score']), 'ours_score': score,
                     'agrees': found and abs(score - float(row['score'])) < .00001})
    write_rows('C_q1_tie_score_agreement', ties)
    write_json(DESTINATION / 'C_agreement_summary.json', {'exported_records': len(checks), 'unique_d30_positives': len(rows),
        'counts': dict(counts), 'tie_records': len(ties), 'tie_scores_agree': sum(row['agrees'] for row in ties),
        'full_dataset_check_possible': False, 'reason': 'adopted/dataset.csv contains four aggregate cohort/horizon rows, no per-CVE scores.'})


def publication_timestamps(reader):
    timestamps = np.zeros(len(reader.listings), dtype=np.int64)
    with (reader.directory / 'snapshot_records.jsonl').open() as handle:
        for line in handle:
            row = json.loads(line)
            # The release writer emits catalogue order, not an explicit column.
            position = int(np.searchsorted(reader.catalog['identifiers'], row['cve_id']))
            moment = datetime.fromisoformat(row['published'].replace('Z', '+00:00'))
            timestamps[position] = int((moment.replace(tzinfo=None) - datetime(1970, 1, 1)).total_seconds() * 1000)
    return timestamps


def run_cell(reader, lookup, vectors, labels, timestamps, name, start, end, horizon, label_name):
    published = reader.catalog['published']
    scope = (published >= start) & (published <= end)
    mature = published + horizon + 180 <= reader.manifest['last_day']
    columns = np.flatnonzero(scope & mature)
    days = published[columns] + horizon
    visible = lookup.visible(columns, days)
    dates = labels[label_name][columns]
    known = (dates > 0) & (dates <= days)
    epss = lookup.epss(columns, days)
    choices = vectors.batch(columns, days)
    cvss = []
    sources = []
    for choice in choices:
        cvss.append(choice[0])
        sources.append(choice[1])
    cvss = np.asarray(cvss)
    eligible = visible & ~known & ((epss >= 0) | (cvss >= 0))
    positives = (dates > days) & (dates <= days + 180)
    selected_columns = columns[eligible]
    positive_flags = positives[eligible]
    methods = {}
    scores_by_method = {'epss': epss[eligible], 'cvss': cvss[eligible]}
    for method, scores in scores_by_method.items():
        methods[method] = budget_selection(scores, timestamps[selected_columns], reader.catalog['identifiers'][selected_columns], .05)
    context = {'cohort': name, 'horizon': horizon, 'label': label_name}
    cells, intervals = evaluate_methods(methods, positive_flags, published[selected_columns], context, [('epss', 'cvss')])
    for cell in cells:
        cell.update(tie_bounds(scores_by_method[cell['method']], methods[cell['method']], positive_flags))
    flow = dict(context, scope=int(scope.sum()), incomplete_followup=int((scope & ~mature).sum()),
                mature_scope=len(columns), rejected_at_t=int((~visible).sum()),
                known_label=int((visible & known).sum()), no_score=int((visible & ~known & ~((epss >= 0) | (cvss >= 0))).sum()),
                eligible=int(eligible.sum()), positives=int(positive_flags.sum()))
    details = []
    eligible_epss = epss[eligible]
    eligible_cvss = cvss[eligible]
    for index, column in enumerate(selected_columns):
        details.append(dict(context, cve=str(reader.catalog['identifiers'][column]), published=iso(published[column]),
                            decision_day=iso(published[column] + horizon), epss=float(eligible_epss[index]), cvss=float(eligible_cvss[index]),
                            positive=bool(positive_flags[index]), selected_epss=bool(methods['epss'][index]), selected_cvss=bool(methods['cvss'][index])))
    return cells, intervals, flow, details


def run(reader, lookup, vectors, labels, provenance):
    ancillary = verify_ancillary(provenance)
    run_agreement(reader, lookup, vectors, ancillary)
    timestamps = publication_timestamps(reader)
    cells = []
    intervals = []
    flows = []
    details = []
    cohorts = [('paper_2025', ordinal('2025-03-17'), ordinal('2025-12-31')),
               ('paper_Q1_2026', ordinal('2026-01-01'), ordinal('2026-03-31'))]
    for year in range(2021, 2027):
        start = max(ordinal(f'{year}-01-01'), reader.manifest['first_day'])
        cohorts.append((str(year), start, min(ordinal(f'{year}-12-31'), reader.manifest['last_day'])))
    for name, start, end in cohorts:
        for horizon in (0, 30):
            for label in ('kev', 'extended_evidence_all'):
                measurements, paired, flow, cves = run_cell(reader, lookup, vectors, labels, timestamps, name, start, end, horizon, label)
                cells.extend(measurements)
                intervals.extend(paired)
                flows.append(flow)
                details.extend(cves)
                print('C cohort', name, horizon, label, flush=True)
    write_rows('C_cells', cells)
    write_rows('C_cohort_flow', flows)
    write_rows('C_decisions', details)
    write_json(DESTINATION / 'C_intervals.json', intervals)
