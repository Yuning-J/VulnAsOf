"""One-column vector figures for the frozen review measurements."""
from collections import Counter
from datetime import date

import matplotlib as mpl
from matplotlib.colors import to_rgba
from matplotlib.dates import DateFormatter, MonthLocator
from matplotlib.figure import Figure
from matplotlib.ticker import FixedLocator, NullLocator, PercentFormatter, ScalarFormatter


LAG_SERIES = (
    ('cna_adp_days', 'CNA/ADP product', '#23685f', '-'),
    ('nvd_days', 'NVD vulnerable product', '#205481', '--'),
    ('kev_days', 'KEV listing', '#9a4424', '-.'),
)
MODEL_SWITCHES = (date(2025, 3, 17), date(2026, 6, 15))
EPSS_MARKER_AREA_PER_POSITIVE = 3 * .85 ** 2
EPSS_MARKER_STYLE = {'facecolor': to_rgba('#c2d5e3', .75), 'edgecolor': '#253c4f', 'linewidth': .55}
STYLE = {
    'font.family': 'serif', 'font.size': 7, 'axes.labelsize': 8, 'legend.fontsize': 7,
    'xtick.labelsize': 7, 'ytick.labelsize': 7, 'axes.spines.top': False,
    'axes.spines.right': False, 'axes.linewidth': 0.6, 'axes.axisbelow': True,
    'xtick.major.width': 0.6, 'ytick.major.width': 0.6, 'pdf.fonttype': 42,
}


def percentage_axes(bottom=0, top=1.03):
    figure = Figure(figsize=(3.5, 2.35), facecolor='white')
    axes = figure.subplots()
    axes.set_ylim(bottom, top)
    axes.yaxis.set_major_locator(FixedLocator((0, .25, .50, .75, 1)))
    axes.yaxis.set_major_formatter(PercentFormatter(xmax=1, decimals=0))
    axes.grid(axis='y', color='0.88', linewidth=0.5)
    return figure, axes


def empirical_steps(offsets, longest):
    """Use the full cohort denominator with one step per observed event."""
    events = Counter(day for day in offsets if day is not None)
    days = [0]
    shares = [0]
    cumulative = 0
    for day, count in sorted(events.items()):
        cumulative += count
        days.append(day)
        shares.append(cumulative / len(offsets))
    if days[-1] < longest:
        days.append(longest)
        shares.append(shares[-1])
    return days, shares


def plot_lag(path, rows):
    longest = max(getattr(row, field) for row in rows for field, *_ in LAG_SERIES
                  if getattr(row, field) is not None)
    figure, axes = percentage_axes()
    figure.subplots_adjust(left=.175, right=.955, bottom=.19, top=.89)
    for field, label, color, linestyle in LAG_SERIES:
        offsets = []
        for row in rows:
            offsets.append(getattr(row, field))
        days, shares = empirical_steps(offsets, longest)
        axes.step(days, shares, where='post', label=label, color=color, linestyle=linestyle, linewidth=1.25)
    axes.set_xscale('symlog', linthresh=1, linscale=.75)
    axes.set_xlim(0, longest)
    ticks = []
    for tick in (0, 1, 3, 10, 30, 100, 300):
        if tick <= longest:
            ticks.append(tick)
    axes.xaxis.set_major_locator(FixedLocator(ticks))
    axes.xaxis.set_major_formatter(ScalarFormatter())
    axes.xaxis.set_minor_locator(NullLocator())
    axes.set(xlabel='Days since publication', ylabel='Share of CVEs')
    # Above the axes, as in the EPSS figure: inside, it would cover the curves between days 3 and 30.
    axes.legend(loc='upper center', bbox_to_anchor=(.5, 1.0), bbox_transform=figure.transFigure, ncol=3,
                frameon=False, handlelength=1.7, columnspacing=.8, handletextpad=.4, borderaxespad=.2)
    figure.savefig(path)
    return axes


def plot_epss(path, rows):
    figure, axes = percentage_axes(bottom=-.045, top=1.045)
    figure.subplots_adjust(left=.175, right=.97, bottom=.24, top=.87)
    days, coverage, marker_areas = [], [], []
    for row in rows:
        days.append(date.fromisoformat(row['decision_date']))
        coverage.append(row['coverage'])
        marker_areas.append(EPSS_MARKER_AREA_PER_POSITIVE * row['positives'])
    for day in MODEL_SWITCHES:
        switch = axes.axvline(day, color='.30', linestyle=':', linewidth=1, zorder=1)
    axes.plot(days, coverage, color='#426889', linewidth=.7, zorder=2)
    axes.scatter(days, coverage, s=marker_areas, zorder=3, **EPSS_MARKER_STYLE)
    handles = []
    for positives in (5, 15, 25):
        handles.append(axes.scatter([], [], s=EPSS_MARKER_AREA_PER_POSITIVE * positives,
                                    **EPSS_MARKER_STYLE))
    axes.legend([*handles, switch], ['5 positives', '15', '25', 'Model switch'],
                loc='lower center', bbox_to_anchor=(.5, 1.035), frameon=False,
                ncols=4, columnspacing=.9, handletextpad=.35, borderaxespad=0)
    axes.xaxis.set_major_locator(MonthLocator(bymonth=(1, 7)))
    axes.xaxis.set_major_formatter(DateFormatter('%b\n%Y'))
    axes.margins(x=.02)
    axes.set(xlabel='Decision date', ylabel='KEV coverage')
    figure.savefig(path)


def plot_chain(path, distributions, labels, medians):
    figure, axes = percentage_axes(bottom=-.035)
    figure.subplots_adjust(left=.175, right=.965, bottom=.15, top=.96)
    boxes = axes.boxplot(distributions, widths=.40, patch_artist=True,
                        boxprops={'linewidth': .8, 'edgecolor': '.25'},
                        medianprops={'color': '.10', 'linewidth': 1.25},
                        whiskerprops={'linewidth': .75, 'color': '.25'},
                        capprops={'linewidth': .75, 'color': '.25'},
                        flierprops={'marker': 'o', 'markersize': 2.1, 'markerfacecolor': 'none',
                                    'markeredgecolor': '.25', 'markeredgewidth': .55})
    for box, color, hatch in zip(boxes['boxes'], ('#eef2f5', '#d8e3eb', '#cddbd8', '#b8d1cc'),
                                 ('', '//', '\\\\', 'xx'), strict=True):
        box.set(facecolor=color, hatch=hatch)
    for position, median in enumerate(medians, start=1):
        axes.annotate(f'{median:.1%}', (position + .20, median), xytext=(3, 0),
                      textcoords='offset points', va='center', color='.15')
    axes.set_xticks(range(1, 5), labels)
    axes.tick_params(axis='x', length=0)
    axes.set_xlim(0, 4.63)
    tick_label = axes.get_xticklabels()[0]
    axes.text(0, 0, 'Matcher\nScores', transform=tick_label.get_transform(), ha='left',
              va=tick_label.get_va(), fontsize=tick_label.get_fontsize(), color='.25')
    axes.set(ylabel='Coverage before KEV listing')
    figure.savefig(path)


def write_plots(destination, lag_rows, epss_rows, distributions, labels, medians):
    with mpl.rc_context(STYLE):
        plot_lag(destination / 'fig_day0_gap.pdf', lag_rows)
        plot_epss(destination / 'fig_epss_dates.pdf', epss_rows)
        plot_chain(destination / 'fig_chain_2x2.pdf', distributions, labels, medians)
