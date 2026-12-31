"""Draw the EPSS score of KEV-listed CVEs on the days around their listing."""
import argparse
import csv
from pathlib import Path

import matplotlib as mpl
from matplotlib.figure import Figure
from matplotlib.ticker import FixedLocator

from experiments.review_figures_plots import STYLE

SERIES = Path('results/revision_diagnostics_v1/event_series.csv')
SAMPLES = (('overall', 'All', '#3d3d3d', '-'), ('balanced', 'Published 30+ days earlier', '#205481', '--'))
LISTING_COLOUR = '#9a4424'


def read_series(path, sample):
    """Return relative days with the median and quartiles of one sample, all model versions."""
    days, lower, median, upper = [], [], [], []
    with path.open(newline='') as handle:
        for row in csv.DictReader(handle):
            if row['sample'] == sample and row['listing_version'] == 'all':
                days.append(int(row['tau']))
                lower.append(float(row['q25']))
                median.append(float(row['median']))
                upper.append(float(row['q75']))
    return days, lower, median, upper


def plot_event_study(path, series_path):
    with mpl.rc_context(STYLE):
        figure = Figure(figsize=(3.5, 2.0), facecolor='white')
        axes = figure.subplots()
        figure.subplots_adjust(left=.17, right=.97, bottom=.2, top=.8)
        for sample, label, colour, linestyle in SAMPLES:
            days, lower, median, upper = read_series(series_path, sample)
            if sample == 'overall':
                axes.fill_between(days, lower, upper, color='0.85', linewidth=0, label='Quartiles, all')
            axes.plot(days, median, color=colour, linestyle=linestyle, linewidth=1.2, label=f'Median, {label[0].lower()}{label[1:]}')
        axes.axvline(0, color=LISTING_COLOUR, linewidth=1)
        axes.text(-1, .4, 'KEV listing', color=LISTING_COLOUR, ha='right', va='center')
        axes.set_yscale('log')
        axes.set_ylim(2e-4, 1)
        axes.yaxis.set_major_locator(FixedLocator((.001, .01, .1, 1)))
        axes.set_yticklabels(('0.001', '0.01', '0.1', '1'))
        axes.yaxis.set_minor_locator(FixedLocator(()))
        axes.set_xlim(-30, 30)
        axes.xaxis.set_major_locator(FixedLocator((-30, -20, -10, 0, 10, 20, 30)))
        axes.set_xlabel('Days relative to KEV listing')
        axes.set_ylabel('EPSS score')
        axes.grid(axis='y', color='0.9', linewidth=0.5)
        axes.legend(loc='upper center', bbox_to_anchor=(.5, 1.0), bbox_transform=figure.transFigure, ncol=2, frameon=False, handlelength=1.6, borderaxespad=.2, labelspacing=.2, columnspacing=1)
        figure.savefig(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path, help='Output PDF path')
    parser.add_argument('--series', type=Path, default=SERIES)
    arguments = parser.parse_args()
    plot_event_study(arguments.destination, arguments.series)


if __name__ == '__main__':
    main()
