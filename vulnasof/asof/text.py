"""Reverse description and CWE history with independent conservative trust bounds."""
from vulnasof.sources.validation import utc_day


def cwe_keys(detail, side):
    assignments = set()
    if detail[side] is not None:
        for identifier in detail[side]:
            assignments.add((detail[side + '_source'], identifier))
    return assignments


def terminal_cwes(snapshot_cwes, events):
    """Infer terminal source memberships while respecting the flattened snapshot.

    The snapshot omits CWE source attribution. The latest operation on each
    source/identifier supplies that attribution; unmentioned snapshot IDs keep
    an unattributed membership. Sources sharing an ID must undo independently.
    """
    memberships = {}
    for event in events:
        for detail in reversed(event['details']):
            if detail['kind'] != 'CWE' or detail['bad']:
                continue
            if detail['action'] in ('Added', 'Changed'):
                for key in cwe_keys(detail, 'new'):
                    memberships.setdefault(key, True)
            if detail['action'] in ('Removed', 'Changed'):
                for key in cwe_keys(detail, 'old'):
                    memberships.setdefault(key, False)
    assignments = set()
    for key, present in memberships.items():
        if present and key[1] in snapshot_cwes:
            assignments.add(key)
    for identifier in snapshot_cwes:
        if not any(key[1] == identifier for key in assignments):
            assignments.add(('unattributed', identifier))
    return assignments


def public_cwes(assignments):
    identifiers = set()
    for source, identifier in assignments:
        identifiers.add(identifier)
    return sorted(identifiers)


def undo_text(value, detail, kind):
    """Return the preceding value and whether this transition could be verified."""
    action = detail['action']
    old = detail['old']
    new = detail['new']
    if detail['bad'] or action not in ('Added', 'Changed', 'Removed'):
        return value, True
    if kind == 'Description':
        expected = new if action in ('Added', 'Changed') else ''
        preceding = old if action in ('Removed', 'Changed') else ''
        return preceding if preceding is not None else value, expected is None or preceding is None or value != expected
    assignments = value.copy()
    failed = False
    if action in ('Added', 'Changed'):
        new_keys = cwe_keys(detail, 'new')
        if new is None or not new_keys.issubset(assignments):
            failed = True
        if new is not None:
            assignments.difference_update(new_keys)
    if action in ('Removed', 'Changed'):
        old_keys = cwe_keys(detail, 'old')
        if old is None or (action == 'Removed' and any(key in assignments for key in old_keys)):
            failed = True
        if old is not None:
            assignments.update(old_keys)
    return assignments, failed


def reconstruct_text(published_day, snapshot_value, events, kind):
    """Return daily change points, latest failing undo day and failure evidence.

    Events must be newest first, ordered by change ID descending at equal times.
    None denotes an unknown value; empty text/list denotes known absence. With
    no received event, residual values are assumed present from publication.
    """
    value = terminal_cwes(snapshot_value, events) if kind == 'CWE' else snapshot_value
    states = {}
    trust_day = 0
    failures = []
    previous_day = None
    for event in events:
        event_day = utc_day(event['created'])
        if event_day != previous_day:
            states[event_day] = value
            previous_day = event_day
        for detail_index in range(len(event['details']) - 1, -1, -1):
            detail = event['details'][detail_index]
            if detail['kind'] != kind:
                continue
            value, failed = undo_text(value, detail, kind)
            if failed:
                trust_day = max(trust_day, event_day)
                failures.append([event['created'], event['change_id'], detail_index, 'undo mismatch or malformed detail'])
    baseline_value = value
    for effective_day in sorted(states):
        if effective_day <= published_day:
            baseline_value = states[effective_day]
    states.setdefault(published_day, baseline_value)
    points = []
    previous = object()
    for effective_day in sorted(states):
        if effective_day < published_day:
            continue
        visible_value = states[effective_day] if effective_day >= trust_day else None
        if visible_value is not None and kind == 'CWE':
            visible_value = public_cwes(visible_value)
        if visible_value != previous:
            points.append((effective_day, visible_value))
            previous = visible_value
    return points, trust_day, failures
