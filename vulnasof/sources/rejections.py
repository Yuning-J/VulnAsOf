"""Classify terminally rejected CVEs from explicit public and rejection events."""
from collections import Counter
from datetime import date
import gzip
import json
import re

import numpy as np

from vulnasof.signals.files import write_csv, write_json
from vulnasof.sources.validation import utc_day


def rejected_text(text):
    return isinstance(text, str) and re.match(r'^\s*(?:\*\*\s*REJECT(?:ED)?\s*\*\*|Rejected reason:|DEPRECATED\.|DO NOT USE THIS CANDIDATE|This CVE (?:ID|record) has been rejected)', text, re.IGNORECASE) is not None


def event_order(event):
    return event['created'], event['change_id']


def public_evidence(event):
    if event['event_name'] in ('Initial Analysis', 'Modified Analysis', 'Reanalysis', 'CVE Unrejected'):
        return True
    for detail in event['details']:
        if detail['type'] == 'Description':
            for side in ('oldValue', 'newValue'):
                text = detail.get(side)
                if isinstance(text, str) and text.strip() and not rejected_text(text):
                    return True
        if detail['type'] in ('CVSS V2', 'CVSS V3', 'CVSS V3.1', 'CVSS V4.0'):
            return True
    return False


def rejection_date_conflicts(events):
    """Retain incompatible UTC withdrawal dates instead of selecting one source."""
    public_status = True
    rejected_description = None
    conflicts = []
    for event in events:
        if event['event_name'] == 'CVE Unrejected':
            public_status = True
            rejected_description = None
        elif event['event_name'] == 'CVE Rejected':
            if public_status and rejected_description is not None and utc_day(rejected_description) < utc_day(event['created']):
                conflicts.append([rejected_description, event['created']])
            public_status = False
            rejected_description = None
        elif public_status:
            for detail in event['details']:
                if detail['type'] == 'Description' and rejected_text(detail.get('newValue')) and rejected_description is None:
                    rejected_description = event['created']
    return conflicts


def classify_rejection(record, events):
    """Require a dated rejection and affirmative prior public evidence.

    A received rejection description proves rejection on receipt. Missing origin
    or rejection evidence is not inferred from current status or publication lag.
    Complete rejection/unrejection episodes retain their closed inactive
    intervals. A terminal status inconsistent with the recorded sequence stays
    unclassified rather than inventing a missing transition.
    """
    published_day = utc_day(record['published'])
    events = sorted(events, key=event_order)
    rejection_events = []
    received_events = []
    for event in events:
        if event['event_name'] == 'CVE Rejected':
            rejection_events.append(event)
        elif event['event_name'] == 'New CVE Received':
            received_events.append(event)
    receipt_rejected = False
    for event in received_events:
        for detail in event['details']:
            if detail['type'] == 'Description' and rejected_text(detail.get('newValue')):
                receipt_rejected = True
    public_events = []
    for event in events:
        if public_evidence(event):
            public_events.append(event)
    classification = 'unclassified'
    reason = 'no dated rejection event'
    rejection = rejection_events[0] if rejection_events else None
    pauses = []
    status_events = []
    for event in events:
        if event['event_name'] in ('CVE Rejected', 'CVE Unrejected'):
            status_events.append(event)
    valid_status_sequence = True
    pending_rejection = None
    for event in status_events:
        if event['event_name'] == 'CVE Rejected':
            if pending_rejection is None:
                pending_rejection = event
        elif pending_rejection is None:
            valid_status_sequence = False
        else:
            pauses.append([utc_day(pending_rejection['created']), utc_day(event['created'])])
            pending_rejection = None
    if status_events and pending_rejection is None:
        valid_status_sequence = False
    if not valid_status_sequence:
        reason = 'incomplete or contradictory status sequence'
    elif receipt_rejected and not public_events:
        classification = 'rejected_on_receipt'
        reason = 'received description explicitly rejected'
        rejection = received_events[0]
    elif rejection is not None:
        earlier_public = []
        for event in public_events:
            if event_order(event) <= event_order(rejection):
                earlier_public.append(event)
            elif utc_day(event['created']) == utc_day(rejection['created']):
                for detail in event['details']:
                    if detail['type'] == 'Description' and isinstance(detail.get('oldValue'), str) and not rejected_text(detail['oldValue']) and rejected_text(detail.get('newValue')):
                        earlier_public.append(event)
        if earlier_public and published_day <= utc_day(rejection['created']) and not receipt_rejected:
            classification = 'public_before_rejection'
            reason = 'public description, analysis or score before dated rejection'
            rejection = pending_rejection
        else:
            reason = 'no unambiguous public state before rejection'
    date_conflicts = rejection_date_conflicts(events)
    if classification == 'public_before_rejection' and date_conflicts:
        classification = 'unclassified'
        reason = 'rejection description and status disagree on UTC day'
    return {'cve_id': record['cve_id'], 'published_day': published_day, 'classification': classification,
            'rejected_day': utc_day(rejection['created']) if rejection else 0, 'reason': reason,
            'pauses': pauses, 'date_conflicts': date_conflicts, 'events': events}


def classify_rejections(snapshot_path, history_directory, output_directory):
    """Write every decision, yearly counts/delays and twenty examples per group."""
    output_directory.mkdir(parents=True, exist_ok=True)
    records = {}
    events = {}
    with snapshot_path.open() as snapshot_file:
        for line in snapshot_file:
            record = json.loads(line)
            if record['nvd_status'] == 'Rejected':
                records[record['cve_id']] = record
                events[record['cve_id']] = []
    for path in sorted(history_directory.glob('*.json.gz')):
        with gzip.open(path, 'rt') as history_file:
            page = json.load(history_file)
        for wrapper in page['cveChanges']:
            change = wrapper['change']
            if change['cveId'] in records:
                details = []
                for detail in change.get('details', []):
                    if detail['type'] in ('Description', 'CVSS V2', 'CVSS V3', 'CVSS V3.1', 'CVSS V4.0'):
                        details.append(detail)
                events[change['cveId']].append({'created': change['created'], 'change_id': change['cveChangeId'],
                                              'event_name': change['eventName'], 'details': details})
    decisions = {}
    years = {}
    examples = {}
    lag_counts = Counter()
    with (output_directory / 'rejected_cves.jsonl').open('w') as decisions_file:
        for identifier in sorted(records):
            decision = classify_rejection(records[identifier], events[identifier])
            decisions[identifier] = decision
            year = date.fromordinal(decision['published_day']).year
            cohort = years.setdefault(year, {'counts': Counter(), 'public_lags': []})
            cohort['counts']['rejected_in_feeds'] += 1
            cohort['counts'][decision['classification']] += 1
            if decision['classification'] == 'public_before_rejection':
                lag = decision['rejected_day'] - decision['published_day']
                cohort['public_lags'].append(lag)
                lag_counts[(year, lag)] += 1
            bucket = examples.setdefault(decision['classification'], [])
            if len(bucket) < 20:
                bucket.append(decision)
            decisions_file.write(json.dumps(decision) + '\n')
    yearly_rows = []
    total = Counter()
    for year in sorted(years):
        cohort = years[year]
        total.update(cohort['counts'])
        distribution = None
        if cohort['public_lags']:
            quantiles = np.percentile(cohort['public_lags'], [0, 25, 50, 75, 95, 100])
            distribution = []
            for quantile in quantiles:
                distribution.append(float(quantile))
        yearly_rows.append({'year': year, **dict(cohort['counts']), 'lag_min_p25_median_p75_p95_max': distribution})
    lag_rows = []
    for (year, lag), count in sorted(lag_counts.items()):
        lag_rows.append([year, lag, count])
    write_csv(output_directory / 'rejection_lags.csv', ['publication_year', 'days', 'cves'], lag_rows)
    write_json(output_directory / 'rejected_by_year.json', yearly_rows)
    write_json(output_directory / 'rejection_examples.json', examples)
    write_json(output_directory / 'rejection_summary.json', dict(total))
    return decisions
