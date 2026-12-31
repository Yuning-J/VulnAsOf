"""CVSS v3.1 base metrics read from one model reply."""
from dataclasses import dataclass


@dataclass(frozen=True)
class ExtractedMetrics:
    """Metric values by abbreviation; None marks a metric the model left unknown or gave invalidly.

    `unverified_metrics` holds the decided metrics whose quoted evidence is not in the description.
    `problems` describes anything in the reply that could not be used.
    """
    values: dict
    evidence: dict
    unverified_metrics: frozenset
    problems: tuple
