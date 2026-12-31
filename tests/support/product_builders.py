"""Small configurations, notices and additive releases for product tests."""
import json
import sqlite3

from vulnasof.signals.feed_build import build_feed_release
from vulnasof.signals.products import build_product_release
from vulnasof.signals.reader import SignalReader
from vulnasof.sources.affected_products import parse_record_affected
from vulnasof.sources.product_history import parse_configuration_text, parse_product_details
from support.feed_builders import rejected_inputs
from support.text_builders import text_change


def configuration_text(product='one'):
    return f'OR\n     *cpe:2.3:a:vendor:{product}:*:*:*:*:*:*:*:*'


def configuration(product='one'):
    return parse_configuration_text(configuration_text(product))


def product_event(day, action='Added', old=None, new=None, name='CVE Modified', hour=0):
    change = text_change(day, action, old, new, 'CPE Configuration', name=name, hour=hour)
    return {'created': change['created'], 'change_id': change['cveChangeId'],
            'event_name': name, 'details': parse_product_details(change)}


def affected_event(day, modified=False):
    prefix = 'Affected value modified.' if modified else 'New affected value received.  '
    text = prefix + '<a href="https://github.com/CVEProject/cvelistV5/blob/main/cves/2024/0xxx/CVE-2024-0001.json">CVE-2024-0001</a>'
    change = text_change(day, 'Added', new=text, kind='Affected')
    return {'created': change['created'], 'change_id': change['cveChangeId'],
            'event_name': change['eventName'], 'details': parse_product_details(change)}


def product_release(root):
    rejected_inputs(root)
    first_day = 738886
    parent = root / 'parent'
    digest = build_feed_release(parent, root / 'feeds', root / 'history', root / 'epss', root / 'kev.csv',
                                root / 'reports.db', root / 'patches.csv', root / 'provenance.tsv',
                                first_day, first_day + 3, first_day, first_day + 3, [first_day + 1])
    reader = SignalReader(parent, digest)
    connection = sqlite3.connect(':memory:')
    connection.executescript('CREATE TABLE configurations(column_id INTEGER PRIMARY KEY, value TEXT); CREATE TABLE affected(column_id INTEGER PRIMARY KEY, value TEXT); CREATE TABLE events(column_id INTEGER, created TEXT, change_id TEXT, event_name TEXT, details TEXT);')
    for column in range(len(reader.catalog['identifiers'])):
        connection.execute('INSERT INTO configurations VALUES (?,?)', (column, json.dumps(configuration())))
    identifier, record = parse_record_affected({'cveMetadata': {'cveId': 'CVE-2024-0001', 'datePublished': '2024-01-01', 'dateUpdated': '2024-01-03'}, 'containers': {'cna': {'affected': [{'vendor': 'Vendor', 'product': 'Widget', 'defaultStatus': 'affected'}]}}})
    connection.execute('INSERT INTO affected VALUES (?,?)', (0, json.dumps(record)))
    notice = affected_event(2, True)
    connection.execute('INSERT INTO events VALUES (?,?,?,?,?)', (0, notice['created'], notice['change_id'], notice['event_name'], json.dumps(notice['details'])))
    event = product_event(2, new=configuration_text())
    connection.execute('INSERT INTO events VALUES (?,?,?,?,?)', (0, event['created'], event['change_id'], event['event_name'], json.dumps(event['details'])))
    release = root / 'products'
    product_digest = build_product_release(reader, release, connection, {})
    connection.close()
    return release, product_digest, reader
