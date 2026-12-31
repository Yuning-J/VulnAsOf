"""Print the descriptive tables from the version-filtered replay's exact pair counts."""
from collections import Counter
import csv
from fractions import Fraction
from statistics import median

from experiments.version_filter_check import DESTINATION, POLICIES, SAMPLE_SIZE

VARIANTS = ('unfiltered', 'highest', 'lowest')
COUNTS = {'queue': 'Truly affected pairs', 'tickets': 'Tickets offered', 'addressable': 'Addressable KEV pairs'}


def table(headers, rows):
    print('| ' + ' | '.join(headers) + ' |')
    print('| ' + ' | '.join(['---'] * len(headers)) + ' |')
    for row in rows:
        print('| ' + ' | '.join(map(str, row)) + ' |')
    print()


def read_measurements():
    """Validate one grid in draw order. Preserve zero denominators as undefined."""
    cells = {}
    inventories = []
    with (DESTINATION / 'measurements.csv').open(newline='') as handle:
        for row in csv.DictReader(handle):
            name = row['inventory']
            if name not in inventories:
                inventories.append(name)
            key = name, row['policy'], row['variant']
            if key in cells:
                raise ValueError(f'Duplicate measurement: {key}')
            counts = {}
            for field in (*COUNTS, 'dated_fixes', 'snapshot_fixes'):
                counts[field] = int(row[field])
            cells[key] = counts
    if inventories != [f'sampled_{index:03d}' for index in range(SAMPLE_SIZE)]:
        raise ValueError('Inventory order differs')
    for policy in POLICIES.values():
        for variant in VARIANTS:
            pooled = Counter()
            for name in inventories:
                row = cells[name, policy, variant]
                for field in COUNTS:
                    if row[field] != cells[name, 'Two-tier', variant][field]:
                        raise ValueError(f'Policy-specific {field} in {name}')
                    if row[field] > cells[name, policy, 'unfiltered'][field]:
                        raise ValueError(f'Filter increased {field} in {name}')
                pooled.update(row)
            cells['Pooled', policy, variant] = pooled
    return inventories, cells


def effect(row):
    if not row['addressable']:
        return None
    return Fraction(100 * (row['snapshot_fixes'] - row['dated_fixes']), row['addressable'])


def difference(filtered, baseline):
    if filtered is None or baseline is None:
        return None
    return filtered - baseline


def pp(value):
    if value is None:
        return '—'
    return f'{float(value):+.2f}' if value else '0.00'


def count_cells(cells, name, field):
    baseline = cells[name, 'Two-tier', 'unfiltered'][field]
    values = [f'{baseline:,}']
    for variant in VARIANTS[1:]:
        filtered = cells[name, 'Two-tier', variant][field]
        ratio = f'{filtered / baseline:.1%}' if baseline else '—'
        values.append(f'{filtered:,} ({ratio})')
    return values


def effects(cells, name, policy):
    baseline = effect(cells[name, policy, 'unfiltered'])
    values = [pp(baseline)]
    for variant in VARIANTS[1:]:
        filtered = effect(cells[name, policy, variant])
        values.extend((pp(filtered), pp(difference(filtered, baseline))))
    return values


def distribution(cells, inventories, policy, variant):
    values = []
    paired = []
    for name in inventories:
        baseline = effect(cells[name, policy, 'unfiltered'])
        value = effect(cells[name, policy, variant])
        if value is not None:
            values.append(value)
            if baseline is not None:
                paired.append(value - baseline)
    pooled = effect(cells['Pooled', policy, variant])
    delta = difference(pooled, effect(cells['Pooled', policy, 'unfiltered']))
    positive = sum(value > 0 for value in values)
    extent = f'{pp(min(values))} to {pp(max(values))}' if values else '—'
    paired_median = pp(median(paired)) if paired and variant != 'unfiltered' else '—'
    pooled_delta = pp(delta) if variant != 'unfiltered' else '—'
    return [policy, variant, pp(median(values)) if values else '—', extent, f'{positive}/{len(values)}',
            pp(pooled), paired_median, pooled_delta]


def product_counts():
    distinct = Counter()
    slots = Counter()
    with (DESTINATION / 'products.csv').open(newline='') as handle:
        for product in csv.DictReader(handle):
            case = product['case']
            if case == 'no_version' and product['in_2023_dictionary'] == 'False':
                case = 'absent'
            distinct[case] += 1
            slots[case] += int(product['inventories'])
    if slots.total() != 50 * SAMPLE_SIZE:
        raise ValueError('Incomplete product ledger')
    return [
        ['Fixed version', distinct['fixed'], slots['fixed']],
        ['Unknown · absent from the year-end dictionary', distinct['absent'], slots['absent']],
        ['Unknown · only `*` or `-` entries', distinct['no_version'], slots['no_version']],
        ['Unknown · unorderable', distinct['unorderable'], slots['unorderable']],
        ['Total', distinct.total(), slots.total()],
    ]


def main():
    inventories, cells = read_measurements()
    print('## Pooled counts\n')
    print('Parentheses give the filtered count divided by the unfiltered count. '
          'Each inventory–CVE pair counts once, including when a CVE occurs in several inventories.\n')
    rows = []
    for field, label in COUNTS.items():
        rows.append([label, *count_cells(cells, 'Pooled', field)])
    table(['Measure', 'Unfiltered', 'Highest', 'Lowest'], rows)

    print('## Coverage overstatement in percentage points\n')
    print('Positive means the snapshot evaluation overstates pre-listing coverage. '
          'Δ is filtered minus unfiltered. Median Δ is the median of paired changes. '
          'The range and positive count describe the inventory effects themselves.\n')
    rows = []
    for policy in POLICIES.values():
        for variant in VARIANTS:
            rows.append(distribution(cells, inventories, policy, variant))
    table(['Policy', 'Version', 'Median', 'Range', 'Positive', 'Pooled', 'Median Δ', 'Pooled Δ'], rows)

    print('## Dictionary coverage\n')
    table(['Case', 'Distinct products', 'Inventory slots'], product_counts())

    print('## Counts by inventory\n')
    print('U, H and L denote unfiltered, highest and lowest. Inventory numbers are the suffixes '
          'of the archived `sampled_NNN` names. Ratios in parentheses use the same inventory’s U count.\n')
    rows = []
    for name in [*inventories, 'Pooled']:
        row = [name.removeprefix('sampled_')]
        for field in COUNTS:
            row.extend(count_cells(cells, name, field))
        rows.append(row)
    table(['ID', 'Queue U', 'Queue H', 'Queue L', 'Tickets U', 'Tickets H', 'Tickets L',
           'KEV U', 'KEV H', 'KEV L'], rows)

    print('## Paired overstatement by inventory\n')
    print('All values are percentage points. Deltas use unrounded effects.\n')
    rows = []
    for name in [*inventories, 'Pooled']:
        row = [name.removeprefix('sampled_')]
        for policy in POLICIES.values():
            row.extend(effects(cells, name, policy))
        rows.append(row)
    table(['ID', 'Two-tier U', 'H', 'ΔH', 'L', 'ΔL', 'CVSS-any U', 'H', 'ΔH', 'L', 'ΔL'], rows)


if __name__ == '__main__':
    main()
