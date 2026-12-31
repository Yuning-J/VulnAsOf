"""Retrieve a UTC retrieval-dated CISA KEV CSV snapshot."""
import csv
import io

from vulnasof.sources.validation import cve_identifier, utc_day


def validate_kev(content):
    reader = csv.DictReader(io.StringIO(content.decode('utf-8-sig')))
    if reader.fieldnames is None or not all(field in reader.fieldnames for field in ('cveID', 'dateAdded')):
        raise ValueError('KEV CSV is missing required columns')
    identifiers = set()
    for row in reader:
        identifier = cve_identifier(row['cveID'])
        if identifier in identifiers:
            raise ValueError(f'Duplicate KEV CVE: {identifier}')
        identifiers.add(identifier)
        utc_day(row['dateAdded'])
    return len(identifiers)


def fetch_kev(store, client, latest_allowed_day):
    url = 'https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv'
    retrieval_day = client.now().date()
    if retrieval_day > latest_allowed_day:
        raise ValueError('Current KEV retrieval day exceeds the latest allowed day')
    relative_path = f'labels/known_exploited_vulnerabilities-{retrieval_day}.csv'
    content = store.read(relative_path, url)
    if content is not None:
        return {'downloaded': 0, 'resumed': 1, 'file': relative_path, 'records': validate_kev(content)}
    download = client.get(url, timeout=90, attempts=6, retry_step=20, spacing=0.6)
    if download.retrieved_at.date() > latest_allowed_day:
        raise ValueError(f'KEV retrieval crossed beyond the latest allowed day: {url}')
    records = validate_kev(download.content)
    relative_path = f'labels/known_exploited_vulnerabilities-{download.retrieved_at.date()}.csv'
    store.save(relative_path, url, download)
    return {'downloaded': 1, 'resumed': 0, 'file': relative_path, 'records': records}
