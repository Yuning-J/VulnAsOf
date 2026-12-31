"""Compare the window and rejected-universe corrections without conflating them."""
import argparse
import csv
import json
from pathlib import Path

from vulnasof.signals.files import verify_release, write_csv, write_json


def table_rows(directory, filename):
    with (directory / filename).open(newline='') as table_file:
        return list(csv.DictReader(table_file))


def outcome_key(row, fixed=False):
    return (row['policy'], float(row['capacity']), row.get('label_set', 'kev'), row['cohort'], 'fixed60' if fixed else 'full')


def comparable_rows(directory):
    rows = {}
    for filename, fixed in (('outcomes.csv', False), ('fixed_followup.csv', True)):
        for row in table_rows(directory, filename):
            if row['mode'] == 'inflow' and row['population'] == 'primary':
                if fixed and int(row['followup_days']) != 60:
                    raise ValueError('Comparison requires 60-day follow-up tables')
                rows[outcome_key(row, fixed)] = row
    return rows


def optional_number(value):
    return float(value) if value not in ('', None) else None


def baseline_reuse_proof(current_release, schedule_release, run_directory):
    """Accept prior schedules only when every original input file is identical."""
    current, current_digest = verify_release(current_release)
    original, original_digest = verify_release(schedule_release)
    metadata = json.loads((run_directory / 'runs.json').read_text())
    if metadata['release_sha256'] != original_digest:
        raise ValueError('Baseline schedules do not belong to the verified original release')
    if current['first_day'] != original['first_day'] or current['last_day'] != original['last_day']:
        raise ValueError('Baseline schedule window differs')
    for filename, digest in original['files'].items():
        if current['files'].get(filename) != digest:
            raise ValueError(f'Baseline schedule input differs: {filename}')
    return {'current_manifest': current_digest, 'schedule_manifest': original_digest, 'identical_files': len(original['files']),
            'runs': str(run_directory), 'reason': 'all original signal and label files are byte-identical; text does not enter these policies'}


def compare_tables(baseline_tables, window_tables, restored_tables, output):
    output.mkdir(parents=True, exist_ok=False)
    baseline = comparable_rows(baseline_tables)
    window = comparable_rows(window_tables)
    restored = comparable_rows(restored_tables)
    if set(baseline) != set(window) or set(window) != set(restored):
        raise ValueError('Three-release table keys differ')
    largest = {'window': None, 'restoration': None, 'headline_window': None, 'headline_restoration': None}
    rows = []
    headline_rows = []
    for key in sorted(baseline):
        policy, fraction, labels, cohort, followup = key
        for metric in ('coverage', 'mean_exposure'):
            old = optional_number(baseline[key][metric])
            cropped = optional_number(window[key][metric])
            admitted = optional_number(restored[key][metric])
            window_delta = cropped - old if old is not None and cropped is not None else None
            restoration_delta = admitted - cropped if cropped is not None and admitted is not None else None
            row = [policy, fraction, labels, cohort, followup, metric, old, cropped, admitted, window_delta, restoration_delta]
            rows.append(row)
            headline = fraction in (0.15, 0.2) and labels == 'kev' and cohort in ('pooled', 'holdout')
            if headline:
                headline_rows.append(row)
            if metric == 'coverage':
                for correction, delta in (('window', window_delta), ('restoration', restoration_delta)):
                    if delta is None:
                        continue
                    names = [correction]
                    if headline:
                        names.append('headline_' + correction)
                    for name in names:
                        if largest[name] is None or abs(delta) > largest[name]['absolute_change']:
                            largest[name] = {'policy': policy, 'capacity': fraction, 'label_set': labels, 'cohort': cohort,
                                             'followup': followup, 'change': delta, 'absolute_change': abs(delta),
                                             'percentage_points': delta * 100}
    headers = ['policy', 'capacity', 'label_set', 'cohort', 'followup', 'metric', 'baseline', 'window_only', 'restored', 'window_change', 'restoration_change']
    write_csv(output / 'all_outcome_changes.csv', headers, rows)
    write_csv(output / 'headline_comparison.csv', headers, headline_rows)
    write_json(output / 'largest_coverage_changes.json', largest)
    contrast_tables = []
    for directory in (baseline_tables, window_tables, restored_tables):
        contrasts = {}
        for row in table_rows(directory, 'paired_contrasts.csv'):
            if float(row['capacity']) in (0.15, 0.2) and row['cohort'] in ('pooled', 'holdout'):
                key = row['first'], row['second'], row['metric'], float(row['capacity']), row['cohort'], row['bootstrap_unit']
                contrasts[key] = row
        contrast_tables.append(contrasts)
    contrast_rows = []
    for key in sorted(contrast_tables[0]):
        row = list(key)
        for contrasts in contrast_tables:
            for field in ('difference', 'lower_95', 'upper_95', 'p_value', 'holm_p_value'):
                row.append(contrasts[key][field])
        contrast_rows.append(row)
    contrast_headers = ['first', 'second', 'metric', 'capacity', 'cohort', 'bootstrap_unit']
    for release in ('baseline', 'window_only', 'restored'):
        for field in ('difference', 'lower_95', 'upper_95', 'p_value', 'holm_p_value'):
            contrast_headers.append(release + '_' + field)
    write_csv(output / 'paired_contrasts.csv', contrast_headers, contrast_rows)
    return largest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('baseline-tables', 'window-tables', 'restored-tables', 'output', 'current-release', 'schedule-release', 'baseline-runs'):
        parser.add_argument('--' + name, type=Path, required=True)
    options = parser.parse_args()
    proof = baseline_reuse_proof(options.current_release, options.schedule_release, options.baseline_runs)
    largest = compare_tables(options.baseline_tables, options.window_tables, options.restored_tables, options.output)
    write_json(options.output / 'baseline_schedule_reuse.json', proof)
    print(json.dumps(largest, indent=2))


if __name__ == '__main__':
    main()
