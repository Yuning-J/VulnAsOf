"""CVSS v3 selection retaining scorer class and vector version."""
from bisect import bisect_right
from functools import lru_cache
import json

from cvss import CVSS3
import numpy as np


@lru_cache(maxsize=None)
def vector_values(vector):
    score = CVSS3(vector)
    return float(score.base_score), float(score.esc)


def choose_vector(vectors):
    """NVD v3 preferred, otherwise non-NVD v3; 3.1 then highest base.

    The export does not expose provider identifiers beyond NVD/non-NVD classes.
    """
    candidates = []
    for scorer, version, vector in vectors:
        if version not in ('3.0', '3.1'):
            continue
        base, exploitability = vector_values(vector)
        candidates.append((scorer != 0, version != '3.1', -base, scorer, vector, base, exploitability, version))
    if not candidates:
        return (-1.0, 'NONE', '', -1.0, '')
    chosen = min(candidates)
    return chosen[5], 'NVD_PRIMARY' if chosen[3] == 0 else 'CNA', chosen[7], chosen[6], chosen[4]


class VectorLookup:
    def __init__(self, directory, score_lookup):
        self.score_lookup = score_lookup
        self.points = {}
        with (directory / 'cvss_vectors.jsonl').open() as handle:
            for line in handle:
                column, day, vectors = json.loads(line)
                if column not in self.points:
                    self.points[column] = ([], [])
                self.points[column][0].append(day)
                self.points[column][1].append(choose_vector(vectors))

    def get(self, column, day):
        if not self.score_lookup.visible(np.array([column]), np.array([day]))[0]:
            return (-1.0, 'NONE', '', -1.0, '')
        days, choices = self.points.get(column, ([], []))
        position = bisect_right(days, day) - 1
        return choices[position] if position >= 0 else (-1.0, 'NONE', '', -1.0, '')

    def batch(self, columns, days):
        choices = []
        for column, day in zip(columns, days, strict=True):
            choices.append(self.get(int(column), int(day)))
        return choices
