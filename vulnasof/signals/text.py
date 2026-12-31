"""Write defender-visible description and CWE change points and trust evidence."""
import json

from vulnasof.asof.text import reconstruct_text
from vulnasof.sources.text import read_snapshot_text


def build_text(directory, snapshot_path, connection, columns, last_day):
    """Stream per-CVE reverse states into change-point and trust JSONL files."""
    cursor = connection.execute('SELECT column_id, created, change_id, event_name, details FROM text_events ORDER BY column_id, created DESC, change_id DESC')
    pending = next(cursor, None)
    with (directory / 'descriptions.jsonl').open('w') as descriptions_file, (directory / 'cwes.jsonl').open('w') as cwes_file, (directory / 'text_trust.jsonl').open('w') as trust_file, (directory / 'text_reconstruction_failures.jsonl').open('w') as failures_file:
        for identifier, published_day, description, cwes in read_snapshot_text(snapshot_path, last_day):
            column = columns[identifier]
            events = []
            while pending is not None and pending[0] == column:
                events.append({'created': pending[1], 'change_id': pending[2], 'event_name': pending[3], 'details': json.loads(pending[4])})
                pending = next(cursor, None)
            trust_days = []
            for kind, snapshot_value, facts_file in (('Description', description, descriptions_file), ('CWE', cwes, cwes_file)):
                points, trust_day, failures = reconstruct_text(published_day, snapshot_value, events, kind)
                for effective_day, value in points:
                    if effective_day <= last_day:
                        facts_file.write(json.dumps([column, effective_day, value]) + '\n')
                trust_days.append(trust_day)
                for failure in failures:
                    failures_file.write(json.dumps([column, kind, *failure]) + '\n')
            received = any(event['event_name'] == 'New CVE Received' for event in events)
            trust_file.write(json.dumps([column, *trust_days, received]) + '\n')
