"""Follow-up labels and calendar-safe sample selection."""
from datetime import date

import numpy as np


def label(published, kev, evidence, horizon, observed_through):
    """Return (binary outcome, visibility day) after complete inclusive follow-up.

    Evidence predating publication establishes exploitation already known at
    publication. Negatives become visible only at the follow-up boundary.
    """
    end = published + horizon
    if end > observed_through:
        raise ValueError('Incomplete follow-up')
    qualifying = []
    for event in (kev, evidence):
        if 0 < event <= end and event <= observed_through:
            qualifying.append(max(event, published))
    if qualifying:
        return 1, min(qualifying)
    return 0, end


def sample_indices(publications, first_day, last_day, year, horizon, prior=False):
    """Require publication-day features in the dated window and full follow-up.

    All release publications are retained, including later rejections.
    Prior follow-up may end exactly on January 1, per the task contract.
    """
    start = date(year, 1, 1).toordinal()
    end = date(year + 1, 1, 1).toordinal()
    eligible = publications >= first_day
    if prior:
        eligible &= (publications < start) & (publications + horizon <= start)
    else:
        eligible &= (publications >= start) & (publications < end)
    eligible &= publications + horizon <= last_day
    return np.flatnonzero(eligible)
