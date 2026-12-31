"""Build additive product signals while preserving every pinned release file."""
from contextlib import ExitStack
import gzip
import json
import shutil

from vulnasof.asof.product_reconstruction import reconstruct_affected, reconstruct_configurations
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.sources.affected_products import read_affected_archive
from vulnasof.sources.cve_products import verify_cve_archive
from vulnasof.sources.nvd_feeds import feed_paths, feed_provenance, feed_provenance_path, read_feed, timestamp
from vulnasof.sources.product_history import parse_feed_configurations, parse_product_details
from vulnasof.sources.provenance import verify_provenance


def index_product_inputs(connection, reader, feed_directory, history_directory, history_provenance, archive_path, archive_provenance, commit):
    """Validate raw archives and index catalogue-only final values and history."""
    columns = {}
    for column, identifier in enumerate(reader.catalog['identifiers']):
        columns[str(identifier)] = column
    connection.executescript('CREATE TABLE configurations(column_id INTEGER PRIMARY KEY, modified TEXT, value TEXT); CREATE TABLE affected(column_id INTEGER PRIMARY KEY, value TEXT); CREATE TABLE events(column_id INTEGER, created TEXT, change_id TEXT UNIQUE, event_name TEXT, details TEXT);')
    history_digests = verify_provenance(history_provenance, [history_directory])
    archive_source = verify_cve_archive(archive_path, archive_provenance, commit)
    provenance = feed_provenance(feed_directory)
    feeds = []
    for path in feed_paths(feed_directory):
        page, digest = read_feed(path, provenance[path.name])
        feeds.append({'file': str(path), 'sha256': digest, 'generated_at': page['timestamp']})
        for wrapper in page['vulnerabilities']:
            cve = wrapper['cve']
            if cve['id'] not in columns:
                continue
            configurations = parse_feed_configurations(cve.get('configurations', []))
            modified = timestamp(cve['lastModified']).isoformat()
            connection.execute('INSERT INTO configurations VALUES (?,?,?) ON CONFLICT(column_id) DO UPDATE SET modified=excluded.modified, value=excluded.value WHERE excluded.modified >= configurations.modified', (columns[cve['id']], modified, json.dumps(configurations)))
        connection.commit()
        print('Products feed ' + path.name, flush=True)
    for record_number, (identifier, record) in enumerate(read_affected_archive(archive_path)):
        if identifier in columns:
            connection.execute('INSERT INTO affected VALUES (?,?)', (columns[identifier], json.dumps(record)))
        if record_number % 50000 == 0:
            connection.commit()
            print(f'Affected records {record_number}', flush=True)
    connection.commit()
    index_product_history(connection, columns, history_directory)
    return {'feeds': feeds, 'feed_provenance_sha256': sha256_file(feed_provenance_path(feed_directory)),
            'history': history_digests, 'history_provenance_sha256': sha256_file(history_provenance), 'cve_program': archive_source}


def index_product_history(connection, columns, history_directory):
    """Index complete raw history after feed and archive validation."""
    windows = {}
    for page_number, path in enumerate(sorted(history_directory.glob('*.json.gz'))):
        with gzip.open(path, 'rt') as history_file:
            page = json.load(history_file)
        window = path.name.split('_')[0]
        total, offsets = windows.setdefault(window, (page['totalResults'], []))
        if total != page['totalResults'] or len(page['cveChanges']) != page['resultsPerPage']:
            raise ValueError('Inconsistent history page')
        offsets.append((page['startIndex'], len(page['cveChanges'])))
        for wrapper in page['cveChanges']:
            change = wrapper['change']
            if change['cveId'] not in columns:
                continue
            details = parse_product_details(change)
            # Events after the replay horizon must still be undone from the final feed.
            if details or change['eventName'] == 'New CVE Received':
                connection.execute('INSERT INTO events VALUES (?,?,?,?,?)', (columns[change['cveId']], change['created'], change['cveChangeId'], change['eventName'], json.dumps(details)))
        connection.commit()
        if page_number % 25 == 0:
            print(f'Products history page {page_number + 1}', flush=True)
    for window, (total, offsets) in windows.items():
        observed = 0
        for offset, count in sorted(offsets):
            if offset != observed:
                raise ValueError('Non-contiguous history window: ' + window)
            observed += count
        if observed != total:
            raise ValueError('Incomplete history window: ' + window)
    connection.execute('CREATE INDEX product_event_order ON events(column_id, created DESC, change_id DESC)')
    connection.commit()


def product_events(connection, column):
    events = []
    for created, change_id, event_name, details in connection.execute('SELECT created, change_id, event_name, details FROM events WHERE column_id=? ORDER BY created DESC, change_id DESC', (column,)):
        events.append({'created': created, 'change_id': change_id, 'event_name': event_name, 'details': json.loads(details)})
    return events


def build_product_release(reader, destination, connection, sources):
    """Copy inherited bytes; add schema-4 points, trust, notices and failure evidence."""
    destination.mkdir(parents=True, exist_ok=False)
    for filename in reader.manifest['files']:
        shutil.copyfile(reader.directory / filename, destination / filename)
    return write_product_signals(reader, destination, connection, sources)


def write_product_signals(reader, destination, connection, sources):
    """Write product files and their manifest beside byte-preserved parent files."""
    filenames = ('configurations.jsonl', 'affected_products.jsonl', 'product_trust.jsonl', 'product_reconstruction_failures.jsonl', 'affected_notices.jsonl')
    with ExitStack() as stack:
        handles = {}
        for filename in filenames:
            handles[filename] = stack.enter_context((destination / filename).open('w'))
        for column, identifier in enumerate(reader.catalog['identifiers']):
            published_day = int(reader.catalog['published'][column])
            final_row = connection.execute('SELECT value FROM configurations WHERE column_id=?', (column,)).fetchone()
            if final_row is None:
                raise ValueError('Catalogue CVE missing from feeds: ' + identifier)
            affected_row = connection.execute('SELECT value FROM affected WHERE column_id=?', (column,)).fetchone()
            record = json.loads(affected_row[0]) if affected_row else None
            events = product_events(connection, column)
            points, trust_day, failures, branch = reconstruct_configurations(published_day, json.loads(final_row[0]), events)
            affected_points, affected_branch, affected_trust = reconstruct_affected(published_day, record, events)
            for filename, change_points in (('configurations.jsonl', points), ('affected_products.jsonl', affected_points)):
                for day, value in change_points:
                    if day <= reader.manifest['last_day']:
                        handles[filename].write(json.dumps([column, day, value], separators=(',', ':')) + '\n')
            handles['product_trust.jsonl'].write(json.dumps([column, trust_day, branch, affected_trust, affected_branch]) + '\n')
            for failure in failures:
                handles['product_reconstruction_failures.jsonl'].write(json.dumps([column, *failure]) + '\n')
            for event in reversed(events):
                for detail in event['details']:
                    if detail['kind'] == 'Affected':
                        handles['affected_notices.jsonl'].write(json.dumps([column, event['created'], event['change_id'], detail]) + '\n')
            if column % 50000 == 0:
                print(f'Product reconstruction {column}', flush=True)
    write_json(destination / 'product_sources.json', sources)
    manifest = dict(reader.manifest)
    manifest['files'] = dict(reader.manifest['files'])
    manifest['schema_version'] = 4
    manifest['products'] = {'parent_manifest_sha256': reader.digest, 'history_start': '2021-04-01',
                            'censor_day': '2026-10-26', 'affected_history': 'opaque notices; unknown before terminal update/notice bound'}
    for filename in (*filenames, 'product_sources.json'):
        manifest['files'][filename] = sha256_file(destination / filename)
    write_json(destination / 'manifest.json', manifest)
    return sha256_file(destination / 'manifest.json')
