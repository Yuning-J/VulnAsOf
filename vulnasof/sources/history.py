"""Validate and index NVD cvehistory pages for bounded-memory reverse replay."""
import gzip
import json
import sqlite3

from cvss.exceptions import CVSSError

from vulnasof.asof.vectors import history_vector
from vulnasof.sources.validation import cve_identifier, utc_day
from vulnasof.sources.text import parse_text_details


def parse_details(change, failures):
    details = []
    supported = ('CVSS V2', 'CVSS V3', 'CVSS V3.1', 'CVSS V4.0')
    for detail in change.get('details', []):
        if not detail['type'].startswith('CVSS'):
            continue
        annotations = ('CVSS V2 Metadata', 'CVSS V2 Reason', 'CVSS V3.1 Reason', 'CVSS V4.0 Score')
        if detail['type'] in annotations:
            continue
        if detail['type'] not in supported or detail['action'] not in ('Added', 'Changed', 'Removed'):
            raise ValueError(f'Unexpected CVSS history detail: {detail}')
        normalized = {'action': detail['action'], 'old': None, 'new': None, 'bad': False}
        for side in ('old', 'new'):
            if side + 'Value' not in detail:
                continue
            try:
                normalized[side] = history_vector(detail[side + 'Value'], detail['type'], change['sourceIdentifier'])
            except (ValueError, CVSSError) as error:
                # Known malformed vectors remain explicit audit records and invalidate earlier scores.
                normalized['bad'] = True
                failures.append([change['cveId'], change['created'], change['cveChangeId'], str(error)])
        details.append(normalized)
    return details


def index_history(directory, database_path, columns, last_day):
    connection = sqlite3.connect(database_path)
    connection.execute('CREATE TABLE events (column_id INTEGER, created TEXT, change_id TEXT UNIQUE, event_name TEXT, details TEXT)')
    connection.execute('CREATE TABLE text_events (column_id INTEGER, created TEXT, change_id TEXT UNIQUE, event_name TEXT, details TEXT)')
    failures = []
    windows = {}
    for page_number, path in enumerate(sorted(directory.glob('*.json.gz'))):
        with gzip.open(path, 'rt') as history_file:
            page = json.load(history_file)
        window = path.name.split('_')[0]
        offsets = windows.setdefault(window, [page['totalResults'], []])
        if offsets[0] != page['totalResults'] or len(page['cveChanges']) != page['resultsPerPage']:
            raise ValueError(f'Inconsistent history page counts: {path}')
        offsets[1].append((page['startIndex'], len(page['cveChanges'])))
        insertions = []
        text_insertions = []
        for wrapper in page['cveChanges']:
            change = wrapper['change']
            identifier = cve_identifier(change['cveId'])
            event_day = utc_day(change['created'])
            details = parse_details(change, failures)
            text_details = parse_text_details(change)
            if identifier in columns and event_day <= last_day and (text_details or change['eventName'] == 'New CVE Received'):
                text_insertions.append((columns[identifier], change['created'], change['cveChangeId'], change['eventName'], json.dumps(text_details)))
            if identifier in columns and event_day <= last_day and (details or change['eventName'] == 'New CVE Received'):
                insertions.append((columns[identifier], change['created'], change['cveChangeId'], change['eventName'], json.dumps(details)))
        connection.executemany('INSERT INTO events VALUES (?,?,?,?,?)', insertions)
        connection.executemany('INSERT INTO text_events VALUES (?,?,?,?,?)', text_insertions)
        connection.commit()
        if page_number % 50 == 0:
            print(f'History page {page_number + 1}', flush=True)
    for window, (total, offsets) in windows.items():
        observed = 0
        for offset, count in sorted(offsets):
            if offset != observed:
                raise ValueError(f'Non-contiguous history window: {window}')
            observed += count
        if observed != total:
            raise ValueError(f'Incomplete history window: {window}')
    connection.execute('CREATE INDEX event_order ON events(column_id, created DESC, change_id DESC)')
    connection.execute('CREATE INDEX text_event_order ON text_events(column_id, created DESC, change_id DESC)')
    connection.commit()
    return connection, failures
