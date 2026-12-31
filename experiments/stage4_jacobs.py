"""Public-label EPSS threshold and effort evaluations over calendar dates."""
from datetime import date
import gzip

import numpy as np

from experiments.stage4_common import DESTINATION, EXTERNAL, evaluate_methods, iso, ordinal, pin_source, write_rows
from vulnasof.reevaluation.measures import budget_selection, threshold_selection
from vulnasof.reevaluation.score_lookup import version_switch
from vulnasof.signals.files import write_json


def evaluation_dates():
    days = [ordinal('2023-03-07')]
    for year in range(2023, 2027):
        for month in range(1, 13):
            day = date(year, month, 1).toordinal()
            if ordinal('2023-03-07') < day <= ordinal('2026-09-01'):
                days.append(day)
    return days


def run(reader, lookup, labels, provenance):
    switch = version_switch(reader.epss_metadata, 'v2023.03.01')
    headers = []
    for day in ('2022-12-01', '2023-03-06', '2023-03-07'):
        path = EXTERNAL / 'epss_daily' / f'epss_scores-{day}.csv.gz'
        pin_source(path, provenance)
        with gzip.open(path, 'rt') as handle:
            headers.append({'day': day, 'header': handle.readline().strip()})
    if switch[1]['day'] != ordinal('2023-03-07'):
        raise ValueError('Unexpected first public v3 day')
    write_json(DESTINATION / 'B_version_switch.json', {'release_boundary': switch, 'raw_headers': headers})
    rows = []
    intervals = []
    availability = []
    for day in evaluation_dates():
        view = reader.view(day)
        columns = view.columns
        epss = lookup.epss(columns, np.full(len(columns), day))
        # Same universe for every threshold; no score is a negative selection.
        # Compare at the stored precision so exact decimal cutoffs stay inclusive.
        methods = {'epss_ge_0.36': threshold_selection(epss, np.float32(.36)),
                   'epss_ge_0.022': threshold_selection(epss, np.float32(.022)),
                   'epss_ge_0.088': threshold_selection(epss, np.float32(.088))}
        for effort in (.035, .073, .15):
            methods[f'epss_effort_{effort}'] = budget_selection(epss, view.published, view.identifiers, effort, oldest_first=False)
        for mode, scores in (('asof', view.cvss[:, 3] / 10), ('snapshot', reader.catalog['snapshot'][columns, 3] / 10)):
            for threshold in (7, 9.1):
                methods[f'cvss_{mode}_ge_{threshold}'] = threshold_selection(scores, threshold)
            methods[f'cvss_{mode}_effort_0.15'] = budget_selection(scores, view.published, view.identifiers, .15, oldest_first=False)
        comparisons = [('epss_ge_0.022', 'cvss_asof_ge_9.1'), ('epss_ge_0.088', 'cvss_asof_ge_7'),
                       ('epss_effort_0.15', 'cvss_asof_effort_0.15'),
                       ('cvss_snapshot_ge_7', 'cvss_asof_ge_7'), ('cvss_snapshot_ge_9.1', 'cvss_asof_ge_9.1')]
        availability.append({'day': iso(day), 'population': len(columns), 'epss_available': int((epss >= 0).sum()),
                             'cvss_asof_available': int((view.cvss[:, 3] >= 0).sum()), 'model_version': view.model_version})
        for label_name in ('kev', 'extended_evidence_all'):
            dates = labels[label_name][columns]
            positives = (dates > day) & (dates <= day + 30)
            cells, paired = evaluate_methods(methods, positives, view.published,
                {'day': iso(day), 'label': label_name, 'model_version': view.model_version}, comparisons)
            rows.extend(cells)
            intervals.extend(paired)
        print('B date', iso(day), flush=True)
    write_rows('B_cells', rows)
    write_rows('B_availability', availability)
    write_json(DESTINATION / 'B_intervals.json', intervals)
    spreads = []
    for label_name in ('kev', 'extended_evidence_all'):
        for method in methods:
            cells = []
            for row in rows:
                if row['label'] == label_name and row['method'] == method:
                    cells.append(row)
            for metric in ('coverage', 'efficiency', 'effort'):
                defined = []
                for cell in cells:
                    if cell[metric] is not None:
                        defined.append(cell)
                minimum = min(defined, key=lambda cell: cell[metric])
                maximum = max(defined, key=lambda cell: cell[metric])
                values = []
                for cell in defined:
                    values.append(cell[metric])
                spreads.append({'label': label_name, 'method': method, 'metric': metric, 'dates': len(cells),
                                'defined_dates': len(defined), 'minimum': minimum, 'median': float(np.median(values)),
                                'maximum': maximum})
    write_json(DESTINATION / 'B_spread.json', spreads)
