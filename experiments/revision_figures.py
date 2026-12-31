"""Redraw the product-lag and decision-chain figures from the archived figure data."""
import argparse
import csv
from pathlib import Path
from statistics import median, quantiles

import matplotlib as mpl
from matplotlib.figure import Figure
from matplotlib.ticker import FixedLocator, NullLocator, PercentFormatter, ScalarFormatter

from experiments.review_figures_plots import LAG_SERIES, STYLE, empirical_steps

SOURCE = Path('results/review_figures_v4')
# Days from KEV listing to NVD's first vulnerable product; negative when NVD came first.
DIFFERENCE_BINS = ((None, -30, '30+'), (-29, -8, '8–29'), (-7, -1, '1–7'), (0, 0, '0'),
                   (1, 3, '1–3'), (4, 7, '4–7'), (8, None, '8+'))
BEFORE_COLOUR, SAME_COLOUR, AFTER_COLOUR = '#c9d6e2', '#8c8c8c', '#9a4424'
CHAIN_LINES = (('either', 'Dated matcher', '#205481', '-', 'o'), ('snapshot', 'Oracle matcher', '#9a4424', '--', 's'))


def read_lag(path):
    rows = []
    with path.open(newline='') as handle:
        for source in csv.DictReader(handle):
            row = {}
            for field, *_ in LAG_SERIES:
                row[field] = int(source[field]) if source[field] else None
            rows.append(row)
    return rows


def difference_counts(rows):
    """Count CVEs by days from KEV listing to NVD's first product, one count per bin."""
    counts = []
    for lowest, highest, _ in DIFFERENCE_BINS:
        count = 0
        for row in rows:
            difference = row['nvd_days'] - row['kev_days']
            if (lowest is None or difference >= lowest) and (highest is None or difference <= highest):
                count += 1
        counts.append(count)
    return counts


def plot_lag(path, rows):
    """Left: cumulative shares by day. Right: NVD's first product relative to KEV listing, per CVE."""
    figure = Figure(figsize=(3.5, 2.05), facecolor='white')
    shares_axes, difference_axes = figure.subplots(1, 2, gridspec_kw={'width_ratios': (1.05, 1), 'wspace': .42})
    figure.subplots_adjust(left=.13, right=.985, bottom=.24, top=.8)
    longest = max(row[field] for row in rows for field, *_ in LAG_SERIES if row[field] is not None)
    for field, label, colour, linestyle in LAG_SERIES:
        offsets = []
        for row in rows:
            offsets.append(row[field])
        days, shares = empirical_steps(offsets, longest)
        shares_axes.step(days, shares, where='post', label=label, color=colour, linestyle=linestyle, linewidth=1.1)
    shares_axes.set_xscale('symlog', linthresh=1, linscale=.75)
    shares_axes.set_xlim(0, longest)
    shares_axes.set_ylim(0, 1.03)
    shares_axes.xaxis.set_major_locator(FixedLocator((0, 1, 10, 100)))
    shares_axes.xaxis.set_major_formatter(ScalarFormatter())
    shares_axes.xaxis.set_minor_locator(NullLocator())
    shares_axes.yaxis.set_major_locator(FixedLocator((0, .5, 1)))
    shares_axes.yaxis.set_major_formatter(PercentFormatter(xmax=1, decimals=0))
    shares_axes.grid(axis='y', color='0.88', linewidth=0.5)
    shares_axes.set(xlabel='Days since publication', ylabel='Share of CVEs')
    shares_axes.legend(loc='upper center', bbox_to_anchor=(.5, 1.0), bbox_transform=figure.transFigure, ncol=3,
                       frameon=False, handlelength=1.5, columnspacing=.7, handletextpad=.35, borderaxespad=.2)
    counts = difference_counts(rows)
    colours = []
    for lowest, highest, _ in DIFFERENCE_BINS:
        colours.append(SAME_COLOUR if lowest == highest == 0 else AFTER_COLOUR if lowest is not None and lowest > 0 else BEFORE_COLOUR)
    positions = range(len(counts))
    difference_axes.bar(positions, counts, color=colours, width=.8)
    difference_axes.set_xticks(positions, [label for _, _, label in DIFFERENCE_BINS], rotation=45)
    difference_axes.tick_params(axis='x', length=0, pad=1)
    after = sum(count for count, (lowest, _, _) in zip(counts, DIFFERENCE_BINS) if lowest is not None and lowest > 0)
    difference_axes.text(.02, .97, 'NVD first', transform=difference_axes.transAxes, ha='left', va='top', color='#4f6a82')
    difference_axes.text(.98, .97, f'NVD after\nKEV: {after}', transform=difference_axes.transAxes, ha='right', va='top',
                         color=AFTER_COLOUR, linespacing=.95)
    difference_axes.set(xlabel='NVD vs. KEV (days)', ylabel='CVEs')
    difference_axes.set_ylim(0, max(counts) * 1.45)
    figure.savefig(path)
    return counts


def read_chain(path):
    """Group inventory coverage by matcher and score clock."""
    coverage = {}
    with path.open(newline='') as handle:
        for source in csv.DictReader(handle):
            matcher, _, clock = source['arm'].split('/')
            coverage.setdefault((matcher, clock), []).append(float(source['coverage']))
    return coverage


def plot_chain(path, coverage):
    """Median coverage by score clock, one line per matcher, with quartile bars."""
    figure = Figure(figsize=(3.5, 2.05), facecolor='white')
    axes = figure.subplots()
    figure.subplots_adjust(left=.16, right=.72, bottom=.13, top=.96)
    medians = {}
    for matcher, label, colour, linestyle, marker in CHAIN_LINES:
        middles = []
        for position, clock in enumerate(('dated', 'snapshot')):
            values = coverage[(matcher, clock)]
            lower, middle, upper = quantiles(values, n=4, method='inclusive')
            middle = median(values)
            medians[(matcher, clock)] = middle
            middles.append(middle)
            offset = position + (-.03 if matcher == 'either' else .03)
            axes.plot([offset, offset], [lower, upper], color=colour, linewidth=.8, alpha=.6)
        axes.plot((-.03, .97) if matcher == 'either' else (.03, 1.03), middles, color=colour, linestyle=linestyle,
                  marker=marker, markersize=4, linewidth=1.3)
        axes.text(1.09, middles[1], f'{label}\n{middles[1]:.1%}', color=colour, va='center', linespacing=.95)
        axes.text(-.09, middles[0] + (.045 if matcher == 'snapshot' else -.045), f'{middles[0]:.1%}', color=colour,
                  ha='right', va='center')
    axes.set_xlim(-.35, 1.12)
    axes.set_ylim(0, .9)
    axes.set_xticks((0, 1), ('Dated scores', 'Snapshot scores'))
    axes.tick_params(axis='x', length=0)
    axes.yaxis.set_major_locator(FixedLocator((0, .25, .5, .75)))
    axes.yaxis.set_major_formatter(PercentFormatter(xmax=1, decimals=0))
    axes.grid(axis='y', color='0.88', linewidth=0.5)
    axes.set_ylabel('Coverage before listing')
    figure.savefig(path)
    return medians


def flow_segments(axes, left, y, width, values, colours, *, scale=None, height=15):
    """Draw a horizontal count bar with a label centred in each segment."""
    total = sum(values) if scale is None else scale
    for value, colour in zip(values, colours, strict=True):
        length = width * value / total
        axes.barh(y, length, height=height, left=left, color=colour)
        ink = 'white' if colour in (CHAIN_LINES[0][2], CHAIN_LINES[1][2]) else '0.15'
        axes.text(left + length / 2, y, str(value), va='center', ha='center', color=ink)
        left += length


def plot_admission_flow(path, source):
    """Show publication-day gains, timely tickets and displacement in each ranking."""
    rows = []
    with source.open(newline='') as handle:
        for record in csv.DictReader(handle):
            row = {}
            for name, value in record.items():
                row[name] = value if name == 'ranking' else int(value)
            if (row['model_only_publication'] != row['rules_later'] + row['added_timely']
                    or row['added_timely'] != row['ticketed'] + row['unticketed']
                    or row['net'] != row['ticketed'] + row['other_gained'] - row['displaced']):
                raise ValueError('Inconsistent admission flow')
            rows.append(row)
    if len(rows) != 2 or (rows[0]['ranking'], rows[1]['ranking']) != ('Two-tier', 'CVSS'):
        raise ValueError('Expected the two archived rankings in order')
    blue, rust, grey = CHAIN_LINES[0][2], CHAIN_LINES[1][2], '#dedede'
    first = rows[0]
    if (rows[1]['rules_later'], rows[1]['added_timely']) != (first['rules_later'], first['added_timely']):
        raise ValueError('The admission split is drawn once and must not depend on the ranking')
    width, height = 3.5 * 72, 1.55 * 72
    with mpl.rc_context(STYLE):
        figure = Figure(figsize=(3.5, 1.55), facecolor='white')
        axes = figure.add_axes((0, 0, 1, 1))
        axes.set(xlim=(0, width), ylim=(0, height))
        axes.set_axis_off()
        bar_left, bar_width = 40, 116
        axes.text(2, 104, f"Model-only admissions on the publication day ({first['model_only_publication']})",
                  va='center', fontweight='bold')
        flow_segments(axes, bar_left, 88, width - bar_left - 4, (first['rules_later'], first['added_timely']), (grey, blue))
        split_start = bar_left + (width - bar_left - 4) * first['rules_later'] / first['model_only_publication']
        axes.text((bar_left + split_start) / 2, 74.5, 'rules admit later, before listing', ha='center', va='center', color='0.25')
        axes.text((split_start + width - 4) / 2, 74.5, 'added in time', ha='center', va='center', color=blue)
        axes.hlines(64, 2, width - 2, color='0.86', linewidth=.5)
        axes.text(2, 54, f"Of the {first['added_timely']} added in time", va='center', fontweight='bold')
        for x, label, colour in ((175, 'Other\ngains', blue), (207, 'Displaced', rust), (240, 'Net', '0.15')):
            axes.text(x, 52, label, ha='center', va='center', color=colour, linespacing=.9)
        for y, row in zip((33, 13), rows, strict=True):
            axes.text(2, y, row['ranking'], va='center')
            flow_segments(axes, bar_left, y, bar_width, (row['ticketed'], row['unticketed']), (blue, grey), height=13)
            axes.text(175, y, f"+{row['other_gained']}", ha='center', va='center', color=blue)
            axes.text(207, y, f"−{row['displaced']}", ha='center', va='center', color=rust)
            net = row['net']
            axes.text(240, y, f'{net:+d}'.replace('-', '−'), ha='center', va='center', fontsize=9,
                      fontweight='bold', color=blue if net >= 0 else rust)
        axes.text(bar_left + 1, 43.5, 'ticketed', ha='left', va='center', color=blue)
        axes.text(bar_left + bar_width, 43.5, 'no ticket before listing', ha='right', va='center', color='0.25')
        figure.savefig(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path, help='Existing figure directory')
    parser.add_argument('--source', type=Path, default=SOURCE)
    parser.add_argument('--admission-flow', action='store_true', help='Draw just the admission flow from its CSV')
    arguments = parser.parse_args()
    if arguments.admission_flow:
        plot_admission_flow(arguments.destination / 'fig_admission_flow.pdf', arguments.destination / 'admission_flow.csv')
        return
    with mpl.rc_context(STYLE):
        counts = plot_lag(arguments.destination / 'fig_day0_gap.pdf', read_lag(arguments.source / 'fig_day0_gap.csv'))
        medians = plot_chain(arguments.destination / 'fig_chain_2x2.pdf', read_chain(arguments.source / 'fig_chain_2x2.csv'))
    print(counts, medians)


if __name__ == '__main__':
    main()
