"""Dated VulRG inputs; no future outcome labels enter the ranking interface."""
import json

import numpy as np

from vulnasof.policies.vulrg import vulrg_priorities
from vulnasof.reevaluation.vector_lookup import choose_vector


def evidence_component(first_evidence_days, day):
    """Absence of a public signal is an observed zero, never a future positive."""
    return ((first_evidence_days > 0) & (first_evidence_days <= day)).astype(float)


class VulrgSignals:
    """Incrementally apply complete vector states, including unknown tombstones."""

    def __init__(self, directory, size, evidence_days):
        self.evidence_days = evidence_days
        self.events = []
        with (directory / 'cvss_vectors.jsonl').open() as handle:
            for line in handle:
                column, day, vectors = json.loads(line)
                self.events.append((day, column, choose_vector(vectors)[3]))
        self.events.sort(key=lambda event: event[0])
        self.exploitability = np.full(size, -1.0)
        self.previous_day = 0
        self.position = 0
        self.component_counts = np.array([], dtype=np.int8)

    def priorities(self, view):
        if view.day < self.previous_day:
            self.exploitability.fill(-1)
            self.position = 0
        while self.position < len(self.events) and self.events[self.position][0] <= view.day:
            day, column, exploitability = self.events[self.position]
            self.exploitability[column] = exploitability
            self.position += 1
        self.previous_day = view.day
        exploitability = self.exploitability[view.columns]
        evidence = evidence_component(self.evidence_days[view.columns], view.day)
        self.component_counts = (exploitability >= 0).astype(np.int8) + (view.epss >= 0) + 1
        return vulrg_priorities(view, exploitability, evidence)
