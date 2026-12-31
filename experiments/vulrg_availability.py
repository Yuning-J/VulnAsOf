"""Count component availability in the views and decisions actually replayed."""
from datetime import date

import numpy as np


class AvailabilityAudit:
    def __init__(self, signals):
        self.signals = signals
        self.counts = {}

    def priorities(self, view):
        priorities = self.signals.priorities(view)
        year = date.fromordinal(view.day).year
        publications = np.flatnonzero(view.published == view.day)
        self.record(('publication', '', 0, year), publications)
        return priorities

    def record(self, key, positions):
        if key not in self.counts:
            self.counts[key] = np.zeros(4, dtype=np.int64)
        self.counts[key] += np.bincount(self.signals.component_counts[positions], minlength=4)

    def decisions(self, run, view, backlog, selected):
        year = date.fromordinal(view.day).year
        self.record(('backlog_decision', run.policy, run.fraction, year), backlog)
        self.record(('selected_decision', run.policy, run.fraction, year), selected)

    def rows(self):
        rows = []
        for (scope, policy, capacity, year), counts in sorted(self.counts.items()):
            total = int(counts.sum())
            row = {'scope': scope, 'policy': policy, 'capacity': capacity, 'year': year, 'total': total}
            for count in (3, 2, 1, 0):
                row['components_' + str(count)] = int(counts[count])
                row['share_' + str(count)] = float(counts[count] / total) if total else None
            rows.append(row)
        return rows
