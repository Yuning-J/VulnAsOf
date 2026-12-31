"""Draw the dated public signals of one KEV-listed CVE against its later snapshot."""
import argparse
import datetime
import json
from pathlib import Path

import matplotlib as mpl
import numpy as np
from matplotlib.figure import Figure
from matplotlib.ticker import FixedLocator

from experiments.product_lag import naming_history, read_histories
from experiments.review_figures_plots import STYLE

RELEASE = Path('results/epss/release')
EXAMPLE = 'CVE-2024-3273'
SHOWN_DAYS = 32
EVENT_COLOURS = {'cna': '#23685f', 'kev': '#9a4424', 'nvd': '#205481'}
SCORE_COLOUR = '#3d3d3d'


def example_series(release, identifier, shown_days):
    """Return day offsets of the product and listing events and the daily EPSS scores."""
    with np.load(release / 'catalog.npz', allow_pickle=False) as catalog:
        column = int(np.flatnonzero(catalog['identifiers'] == identifier)[0])
        published = int(catalog['published'][column])
    listed = int(np.load(release / 'kev.npy', allow_pickle=False)[column])
    points = read_histories(release, {column: None})[column]
    cna_day = naming_history(points['cna'], True, published)[1]
    nvd_day = naming_history(points['nvd'], False, published, vulnerable_only=True)[1]
    first_file_day = json.loads((release / 'epss_metadata.json').read_text())[0]['day']
    scores = np.load(release / 'epss.npy', mmap_mode='r')
    start = published - first_file_day
    return {
        'published': datetime.date.fromordinal(published),
        'cna': cna_day - published, 'kev': listed - published, 'nvd': nvd_day - published,
        'scores': np.asarray(scores[start:start + shown_days + 1, column], dtype=float),
        'snapshot_score': float(scores[-1, column]),
        'snapshot_day': datetime.date.fromordinal(first_file_day + scores.shape[0] - 1),
    }


def plot_timeline(path, identifier, series):
    """Plot the EPSS steps with the three dated events, and the snapshot value on a broken axis."""
    with mpl.rc_context(STYLE):
        figure = Figure(figsize=(3.5, 2.1), facecolor='white')
        days_axes, snapshot_axes = figure.subplots(1, 2, sharey=True, gridspec_kw={'width_ratios': (7, 1), 'wspace': .08})
        figure.subplots_adjust(left=.13, right=.97, bottom=.19, top=.76)
        scores = series['scores']
        days = np.arange(len(scores))
        days_axes.axvspan(0, series['kev'], color='#f1e9d8', linewidth=0)
        days_axes.step(days, scores, where='post', color=SCORE_COLOUR, linewidth=1.2)
        labels = (('cna', 'CNA names product', 1.31), ('kev', 'KEV listing', 1.18), ('nvd', 'NVD lists product', 1.05))
        for name, label, height in labels:
            day = series[name]
            days_axes.axvline(day, ymax=height / 1.04, color=EVENT_COLOURS[name], linewidth=1,
                              linestyle='--' if name == 'nvd' else '-', clip_on=False)
            days_axes.text(day + .4, height, label, color=EVENT_COLOURS[name], ha='left', va='center')
        days_axes.text(series['kev'] / 2, .6, 'time to\nact', ha='center', va='center', color='#6b5a33')
        highest_before_listing = float(np.nanmax(scores[:series['kev']]))
        if highest_before_listing >= .001:
            raise ValueError('The label states that EPSS stayed below 0.001 before the listing')
        days_axes.text(series['kev'] / 2, .08, '< 0.001', ha='center', va='center')
        jump = int(np.flatnonzero(scores >= .5)[0])
        days_axes.text(jump + .6, scores[jump] - .05, f'{scores[jump]:.2f} from day {jump}', va='top')
        days_axes.set_xlim(-.6, len(scores) - 1)
        days_axes.set_ylim(0, 1.04)
        days_axes.set_xlabel(f'Days since publication ({series["published"]:%-d %B %Y})')
        days_axes.set_ylabel('EPSS score')
        days_axes.xaxis.set_major_locator(FixedLocator((0, 7, 14, 21, 28)))
        days_axes.yaxis.set_major_locator(FixedLocator((0, .5, 1)))
        snapshot_axes.plot([0], [series['snapshot_score']], marker='o', markersize=4, color=SCORE_COLOUR, clip_on=False)
        snapshot_axes.text(0, series['snapshot_score'] - .08, f'{series["snapshot_score"]:.2f}', ha='center', va='top')
        snapshot_axes.set_xlim(-1, 1)
        snapshot_axes.xaxis.set_major_locator(FixedLocator((0,)))
        snapshot_axes.set_xticklabels([f'{series["snapshot_day"]:%b %Y}\nsnapshot'])
        snapshot_axes.spines['left'].set_visible(False)
        snapshot_axes.tick_params(axis='y', length=0)
        figure.savefig(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path, help='Output PDF path')
    parser.add_argument('--release', type=Path, default=RELEASE)
    parser.add_argument('--cve', default=EXAMPLE)
    arguments = parser.parse_args()
    series = example_series(arguments.release, arguments.cve, SHOWN_DAYS)
    plot_timeline(arguments.destination, arguments.cve, series)
    print(json.dumps({'cve': arguments.cve, 'published': series['published'].isoformat(), 'cna_day': series['cna'],
                      'kev_day': series['kev'], 'nvd_day': series['nvd'], 'snapshot_score': series['snapshot_score']}))


if __name__ == '__main__':
    main()
