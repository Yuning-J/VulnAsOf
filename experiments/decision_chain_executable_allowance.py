"""Count pre-replay exposure and convert it to a fixed daily ticket schedule."""
from collections import Counter
from datetime import date

import numpy as np

from experiments.decision_chain_inputs import FIRST, PUBLICATION_LAST, SAMPLE_LAST
from vulnasof.matching.records import value_on, vulnerable_products

CALIBRATION_FIRST = date(2023, 1, 1).toordinal()
ACCRUAL_LAST = PUBLICATION_LAST + 1
CAPACITY_PCT = 15
CALIBRATION_DAYS = 365


def count_2023_affected(publications, configurations, owners):
    """Count each 2023 CVE once per inventory using its year-end configuration."""
    counts = Counter()
    for column, points in configurations:
        if not CALIBRATION_FIRST <= publications[column] <= SAMPLE_LAST:
            continue
        products = vulnerable_products(value_on(points, SAMPLE_LAST))
        if products is None:
            continue
        inventories = set()
        for product in products:
            inventories.update(owners.get(product, ()))
        counts.update(inventories)
    return counts


def pre_replay_tickets(affected_2023, last_day):
    """Offer daily increments of floor(0.15 * A0 * elapsed_days / 365)."""
    days = np.arange(FIRST, last_day + 1, dtype=np.int64)
    elapsed = np.minimum(days, ACCRUAL_LAST) - FIRST
    cumulative = CAPACITY_PCT * affected_2023 * elapsed // (100 * CALIBRATION_DAYS)
    return np.diff(cumulative, prepend=0)
