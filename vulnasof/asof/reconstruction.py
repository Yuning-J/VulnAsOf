"""Undo CVSS events, retaining conservative whole-CVE trust boundaries."""
from collections import Counter

from vulnasof.asof.vectors import base_score
from vulnasof.sources.validation import utc_day


def scores_from_vectors(vectors):
    scores = [-1, -1, -1, -1]
    for (classification, version, vector), count in vectors.items():
        if count > 0:
            scores[classification] = max(scores[classification], base_score(version, vector))
    scores[3] = max(scores[:3])
    return tuple(scores)


def change_count(vectors, key, amount):
    if key is not None:
        vectors[key] += amount
        if vectors[key] <= 0:
            del vectors[key]


def undo_detail(vectors, detail):
    old_key = tuple(detail['old']) if detail['old'] is not None else None
    new_key = tuple(detail['new']) if detail['new'] is not None else None
    failed = detail['bad']
    if detail['action'] in ('Added', 'Changed'):
        failed |= new_key is None or vectors.get(new_key, 0) == 0
        change_count(vectors, new_key, -1)
    if detail['action'] in ('Removed', 'Changed'):
        failed |= old_key is None or (detail['action'] == 'Removed' and vectors.get(old_key, 0) > 0)
        change_count(vectors, old_key, 1)
    return failed


def forward_vectors(events):
    vectors = Counter()
    for event in reversed(events):
        for detail in event['details']:
            if detail['action'] in ('Removed', 'Changed'):
                change_count(vectors, tuple(detail['old']) if detail['old'] is not None else None, -1)
            if detail['action'] in ('Added', 'Changed'):
                change_count(vectors, tuple(detail['new']) if detail['new'] is not None else None, 1)
    return vectors


def reconstruct_cve(published_day, snapshot_vectors, events, first_day, last_day, history_first_day, snapshot_day=None):
    """Return score points, vector states, trust day and origin-event availability.

    Events are ordered newest first, with change identifier descending at equal timestamps.
    Failed undo/origin checks make all scorers unknown before the trust day.
    Without an origin event the residual vectors are assumed present at publication.
    """
    snapshot_day = last_day if snapshot_day is None else snapshot_day
    vectors = snapshot_vectors.copy()
    states = {snapshot_day: vectors.copy()}
    trust_day = first_day
    has_origin = False
    previous_day = None
    for event in events:
        event_day = utc_day(event['created'])
        if event_day != previous_day:
            states[event_day] = vectors.copy()
            previous_day = event_day
        has_origin |= event['event_name'] == 'New CVE Received'
        for detail in reversed(event['details']):
            if undo_detail(vectors, detail):
                trust_day = max(trust_day, event_day)
    if has_origin and (vectors or forward_vectors(events) != snapshot_vectors):
        trust_day = snapshot_day
    baseline_day = max(published_day, history_first_day)
    states.setdefault(baseline_day, vectors.copy())
    baseline = max(first_day, published_day)
    baseline_vectors = Counter()
    for event_day in sorted(states):
        if baseline_day <= event_day <= baseline:
            baseline_vectors = states[event_day]
    chronological = [(baseline, baseline_vectors)]
    for event_day in sorted(states):
        if max(baseline, baseline_day) < event_day <= last_day:
            chronological.append((event_day, states[event_day]))
    score_points = []
    vector_points = []
    previous_scores = None
    previous_vectors = None
    for event_day, event_vectors in chronological:
        usable_vectors = event_vectors if event_day >= trust_day else Counter()
        scores = scores_from_vectors(usable_vectors)
        if scores != previous_scores:
            score_points.append((event_day, scores))
            previous_scores = scores
        if usable_vectors != previous_vectors:
            vector_points.append((event_day, usable_vectors))
            previous_vectors = usable_vectors
    if baseline < trust_day <= last_day:
        trusted_vectors = Counter()
        for event_day, event_vectors in chronological:
            if event_day <= trust_day:
                trusted_vectors = event_vectors
        # The explicit trust-boundary point is retained even when a same-day point exists.
        score_points.append((trust_day, scores_from_vectors(trusted_vectors)))
        score_points.sort(key=point_day)
        vector_points.append((trust_day, trusted_vectors))
        vector_points.sort(key=point_day)
    return score_points, vector_points, trust_day, has_origin


def point_day(point):
    return point[0]
