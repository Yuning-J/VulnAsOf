"""Small HTTP bodies and CLI arguments for retrieval tests."""
import gzip
import json


def epss_content(header='cve,epss', score=0.3):
    percentile = ',0.5' if 'percentile' in header else ''
    csv_content = f'{header}\nCVE-2024-0001,{score}{percentile}\n'
    return gzip.compress(csv_content.encode(), mtime=0)


def history_content(start_index, event_count, total, event_day='2024-01-01'):
    changes = []
    for position in range(start_index, start_index + event_count):
        changes.append({'change': {'cveId': f'CVE-2024-{position + 1:04d}', 'created': event_day + 'T12:00:00.000',
                                   'cveChangeId': event_day + '-' + str(position), 'eventName': 'New CVE Received',
                                   'sourceIdentifier': 'vendor', 'details': []}})
    return json.dumps({'startIndex': start_index, 'resultsPerPage': event_count, 'totalResults': total,
                       'cveChanges': changes}, separators=(',', ':')).encode()


def kev_content():
    return b'cveID,dateAdded\nCVE-2024-0001,2024-01-01\n'


def fetch_arguments(output, first_day, last_day, latest_allowed_day, sources):
    arguments = ['--output', str(output), '--start', first_day, '--end', last_day]
    if latest_allowed_day is not None:
        arguments.extend(('--latest-allowed-day', latest_allowed_day))
    arguments.append('--sources')
    for source in sources:
        arguments.append(source)
    return arguments
