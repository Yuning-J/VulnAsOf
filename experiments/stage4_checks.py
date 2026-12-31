"""Reconcile stage-4 aggregates, day views and immutable source pins."""
from datetime import date
import json
from pathlib import Path

import numpy as np
import pandas as pd

from experiments.stage4_common import DESTINATION, EXTERNAL, RELEASE, ordinal
from vulnasof.reevaluation.score_lookup import ScoreLookup
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.signals.reader import SignalReader


def main():
    provenance = json.loads((DESTINATION / 'provenance.json').read_text())
    reader = SignalReader(RELEASE, provenance['release_manifest_sha256'])
    lookup = ScoreLookup(reader)
    raw_pins = json.loads((RELEASE / 'raw_sources.json').read_text())
    daily_file_comparisons = 0
    for date_text in ('2023-03-07', '2024-04-01', '2024-06-05', '2024-08-02', '2024-08-05', '2026-09-01'):
        day = ordinal(date_text)
        source_day = reader.epss_metadata[day - reader.manifest['first_day']]['source_day']
        path = EXTERNAL / 'epss_daily' / f'epss_scores-{date.fromordinal(source_day)}.csv.gz'
        assert sha256_file(path) == raw_pins[str(path)]
        frame = pd.read_csv(path, comment='#', usecols=['cve', 'epss'])
        positions = pd.Index(frame['cve']).get_indexer(reader.catalog['identifiers'])
        expected = np.full(len(positions), -1.0)
        expected[positions >= 0] = frame['epss'].to_numpy()[positions[positions >= 0]]
        columns = np.arange(len(positions))
        days = np.full(len(positions), day)
        expected[~lookup.visible(columns, days)] = -1
        np.testing.assert_allclose(lookup.epss(columns, days), expected, rtol=0, atol=5e-8)
        daily_file_comparisons += len(positions)
    for name, source in provenance['sources'].items():
        path = Path(name)
        if path.stat().st_size != source['bytes'] or sha256_file(path) != source['sha256']:
            raise AssertionError('Source changed: ' + name)
    comparisons = 0
    for day in (reader.manifest['first_day'], 738584, 738585, 738586, 739076, reader.manifest['last_day']):
        view = reader.view(day)
        days = np.full(len(view.columns), day)
        np.testing.assert_array_equal(lookup.cvss(view.columns, days), view.cvss / 10)
        np.testing.assert_array_equal(lookup.epss(view.columns, days), view.epss)
        comparisons += len(view.columns)
    cells_checked = 0
    for name in ('A_thresholds', 'B_cells', 'C_cells'):
        for row in json.loads((DESTINATION / (name + '.json')).read_text()):
            population, selected, positives, captured = (row[key] for key in ('population', 'selected', 'positives', 'captured'))
            assert 0 <= captured <= min(selected, positives) <= population
            for metric, denominator in (('coverage', positives), ('efficiency', selected), ('effort', population)):
                numerator = selected if metric == 'effort' else captured
                expected = numerator / denominator if denominator else None
                assert row[metric] == expected
            cells_checked += 1
    for row in json.loads((DESTINATION / 'C_cohort_flow.json').read_text()):
        assert row['scope'] == row['incomplete_followup'] + row['mature_scope']
        assert row['mature_scope'] == row['rejected_at_t'] + row['known_label'] + row['no_score'] + row['eligible']
    decisions = json.loads((DESTINATION / 'C_decisions.json').read_text())
    aggregates = {}
    for row in decisions:
        key = (row['cohort'], row['horizon'], row['label'])
        if key not in aggregates:
            aggregates[key] = [0, 0, 0, 0, 0, 0]
        counts = aggregates[key]
        counts[0] += 1
        counts[1] += row['positive']
        counts[2] += row['selected_epss']
        counts[3] += row['selected_cvss']
        counts[4] += row['positive'] and row['selected_epss']
        counts[5] += row['positive'] and row['selected_cvss']
    for cell in json.loads((DESTINATION / 'C_cells.json').read_text()):
        counts = aggregates[(cell['cohort'], cell['horizon'], cell['label'])]
        offset = 0 if cell['method'] == 'epss' else 1
        assert [cell['population'], cell['positives'], cell['selected'], cell['captured']] == [counts[0], counts[1], counts[2 + offset], counts[4 + offset]]
    independent = json.loads((DESTINATION / 'independent_check.json').read_text())
    headline = json.loads((DESTINATION / 'A_patch_day_summary.json').read_text())
    assert independent['status'] == 'PASS'
    assert independent['raw_cohort'] == headline['cohort']
    assert (independent['kev_count'], independent['low_scored'], independent['unscored']) == (headline['paper_kev'], headline['kev_low_scored'], headline['kev_unscored'])
    write_json(DESTINATION / 'checks.json', {'status': 'PASS', 'source_pins': len(provenance['sources']),
        'all_release_files': len(reader.manifest['files']), 'decision_view_cves_compared': comparisons,
        'strict_daily_epss_cves_compared': daily_file_comparisons,
        'raw_epss_files_verified': provenance['raw_epss_files_verified'], 'metric_cells': cells_checked, 'independent_headline': 'PASS', 'C_decision_aggregates': 'PASS'})
    print('Stage-4 integrity and day-view agreement PASS')


if __name__ == '__main__':
    main()
