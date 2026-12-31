"""Read public exploitation timestamps and Project Zero patch dates."""
import csv
import re
import sqlite3

from vulnasof.sources.validation import cve_identifier, utc_day


def read_reports(path, last_day):
    reports = []
    exclusions = []
    connection = sqlite3.connect('file:' + str(path.resolve()) + '?mode=ro&immutable=1', uri=True)
    try:
        for identifier, timestamp, source in connection.execute("SELECT id,timeStamp,source FROM exploits WHERE type='exploitation'"):
            report_day = utc_day(timestamp)
            try:
                cve_identifier(identifier)
            except ValueError as error:
                exclusions.append([identifier, timestamp, source, str(error)])
                continue
            if report_day <= last_day and source != 'CISA':
                reports.append((identifier, report_day, source))
    finally:
        connection.close()
    return reports, exclusions


def read_patch_dates(path, last_day):
    patch_dates = []
    exclusions = []
    with path.open(newline='') as patch_file:
        for entry in csv.DictReader(patch_file):
            raw_day = entry['Date Patched']
            if raw_day in ('', '???', 'N/A', 'Unknown'):
                exclusions.append((entry['CVE'], raw_day, 'missing patch date'))
                continue
            patched_day = utc_day(raw_day)
            if patched_day > last_day:
                continue
            for identifier in re.findall(r'CVE-\d{4}-\d{4,}', entry['CVE']):
                patch_dates.append((identifier, patched_day, 'Project Zero'))
    return patch_dates, exclusions
