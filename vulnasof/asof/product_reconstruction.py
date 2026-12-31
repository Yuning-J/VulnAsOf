"""Conservative reverse reconstruction of NVD configuration multisets."""
from vulnasof.asof.configuration_edits import edit_partial_or
from vulnasof.sources.product_history import canonical_key
from vulnasof.sources.validation import utc_day


def apply_configuration(value, detail, reverse=False):
    """Apply a verified multiset edit; return candidate state and failure reason."""
    if detail['error']:
        return value, 'malformed detail: ' + detail['error']
    removal = detail['new'] if reverse else detail['old']
    addition = detail['old'] if reverse else detail['new']
    configurations = list(value)
    if removal is not None:
        for root in removal:
            if root not in configurations:
                return edit_partial_or(value, removal, addition)
            configurations.remove(root)
    if addition is not None:
        configurations.extend(addition)
    return sorted(configurations, key=canonical_key), None


def value_on(points, day):
    value = None
    for effective_day, point_value in points:
        if effective_day > day:
            break
        value = point_value
    return value


def reconstruct_configurations(published_day, final_value, events):
    """Newest-first events produce day-close points and a conservative trust bound.

    A failed undo hides every earlier day. Without receipt, a terminal value is
    assumed present at publication only when there are no configuration events;
    otherwise the baseline before the first known event is empty. Receipt proves
    an empty origin; a nonempty residual then fails origin verification.
    """
    configurations = final_value
    states = {}
    failures = []
    trust_day = 0
    configuration_events = []
    received_events = []
    for event in events:
        day = utc_day(event['created'])
        if event['event_name'] == 'New CVE Received':
            received_events.append(event)
            states.setdefault(day, configurations)
        edits = []
        for detail in event['details']:
            if detail['kind'] == 'CPE Configuration':
                edits.append(detail)
        if not edits:
            continue
        configuration_events.append(event)
        states.setdefault(day, configurations)
        for detail_index in range(len(edits) - 1, -1, -1):
            configurations, reason = apply_configuration(configurations, edits[detail_index], reverse=True)
            if reason:
                trust_day = max(trust_day, day)
                failures.append([event['created'], event['change_id'], detail_index, reason])
    if received_events:
        branch = 'received_empty_origin'
        origin_day = min(utc_day(event['created']) for event in received_events)
        if configurations:
            trust_day = max(trust_day, origin_day)
            failures.append([received_events[-1]['created'], received_events[-1]['change_id'], -1, 'nonempty received origin'])
        baseline = []
    elif configuration_events:
        branch = 'events_empty_baseline'
        baseline = []
    else:
        branch = 'no_events_final_at_publication'
        baseline = final_value
    for day in sorted(states):
        if day <= published_day:
            baseline = states[day]
    states[published_day] = baseline
    points = []
    previous = object()
    for day in sorted(states):
        if day < published_day:
            continue
        value = states[day] if day >= trust_day else None
        if value != previous:
            points.append((day, value))
            previous = value
    return points, trust_day, failures, branch


def reconstruct_affected(published_day, record, events):
    """Opaque notices bound trust; no notice uses the explicit publication assumption.

    The final archive provides the only affected value. With notices, its lower
    trust bound is the later of the last notice and the record/container update.
    Prior values cannot be recovered from links to mutable current records.
    """
    notice_days = []
    for event in events:
        if any(detail['kind'] == 'Affected' for detail in event['details']):
            notice_days.append(utc_day(event['created']))
    if record is None:
        return [(published_day, None)], 'record_missing', 0
    if not notice_days:
        effective_day = max(published_day, record['published_day'])
        points = []
        if effective_day > published_day:
            points.append((published_day, []))
        points.append((effective_day, record['products']))
        return points, 'publication_assumption', 0
    trust_day = max(max(notice_days), record['updated_day'], record['published_day'], published_day)
    points = [(published_day, None)]
    if trust_day == published_day:
        points = []
    points.append((trust_day, record['products']))
    return points, 'opaque_history_terminal_bound', trust_day
