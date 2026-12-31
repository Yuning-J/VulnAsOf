"""Batched dated lookups equivalent to the release decision view."""
import numpy as np


class ScoreLookup:
    def __init__(self, reader):
        self.reader = reader
        # Stable order retains the last authoritative same-day point.
        ordering = np.lexsort((reader.changes['days'], reader.changes['columns']))
        self.keys = reader.changes['columns'][ordering].astype(np.int64) * 1000000 + reader.changes['days'][ordering]
        self.scores = reader.changes['scores'][ordering]

    def visible(self, columns, days):
        reader = self.reader
        visible = reader.catalog['published'][columns] <= days
        visible &= (reader.rejections[columns] == 0) | (days < reader.rejections[columns])
        for column, retired, resumed in reader.rejection_pauses:
            visible &= ~((columns == column) & (days >= retired) & (days < resumed))
        return visible

    def cvss(self, columns, days):
        columns, days = np.broadcast_arrays(columns, days)
        if np.any(days < self.reader.manifest['first_day']) or np.any(days > self.reader.manifest['last_day']):
            raise ValueError('Decision day outside release window')
        positions = np.searchsorted(self.keys, columns.astype(np.int64) * 1000000 + days, side='right') - 1
        safe_positions = np.maximum(positions, 0)
        known = (positions >= 0) & (self.keys[safe_positions] // 1000000 == columns) & self.visible(columns, days)
        scores = self.scores[safe_positions].copy()
        scores[~known] = -1
        return scores / 10.0

    def epss(self, columns, days):
        columns, days = np.broadcast_arrays(columns, days)
        if np.any(days < self.reader.manifest['first_day']) or np.any(days > self.reader.manifest['last_day']):
            raise ValueError('Decision day outside release window')
        scores = np.asarray(self.reader.epss[days - self.reader.manifest['first_day'], columns], dtype=float).copy()
        scores[~self.visible(columns, days)] = -1
        return scores


def version_switch(metadata, version):
    for position, observation in enumerate(metadata):
        if observation['model_version'] == version:
            previous = metadata[position - 1] if position else None
            return previous, observation
    raise ValueError('Model version not present')
