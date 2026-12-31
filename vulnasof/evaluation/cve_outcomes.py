"""Catalogue-aligned outcome masks and exposure durations."""
from dataclasses import dataclass

import numpy as np


@dataclass(frozen=True)
class CveOutcomes:
    labelled: np.ndarray
    addressable: np.ndarray
    preempted: np.ndarray
    exposure_days: np.ndarray
    censored: np.ndarray
