"""Retrieve current NVD year and modified feeds into a dated snapshot archive."""
import gzip

from vulnasof.sources.nvd_feeds import parse_feed
from vulnasof.sources.validation import utc_day


def fetch_nvd_feeds(store, client, latest_allowed_day, first_year=2002):
    retrieval_day = client.now().date()
    if retrieval_day > latest_allowed_day:
        raise ValueError('Current NVD feed retrieval day exceeds the latest allowed day')
    if not 2002 <= first_year <= retrieval_day.year:
        raise ValueError('Invalid first NVD feed year')
    names = []
    for year in range(first_year, retrieval_day.year + 1):
        names.append(f'nvdcve-2.0-{year}.json.gz')
    names.append('nvdcve-2.0-modified.json.gz')
    summary = {'downloaded': 0, 'resumed': 0, 'directory': f'nvd_feeds/{retrieval_day}', 'files': []}
    for name in names:
        if client.now().date() > latest_allowed_day:
            raise ValueError('Current NVD feed retrieval day exceeds the latest allowed day')
        url = 'https://nvd.nist.gov/feeds/json/cve/2.0/' + name
        relative_path = f'nvd_feeds/{retrieval_day}/{name}'
        content = store.read(relative_path, url)
        download = None
        if content is None:
            download = client.get(url, timeout=180, attempts=6, retry_step=20, spacing=0.6)
            if download.retrieved_at.date() > latest_allowed_day:
                raise ValueError(f'NVD feed retrieval crossed beyond the latest allowed day: {url}')
            content = download.content
        page = parse_feed(gzip.decompress(content))
        if utc_day(page['timestamp']) > latest_allowed_day.toordinal():
            raise ValueError(f'NVD feed generation exceeds the latest allowed day: {url}')
        if download is not None:
            store.save(relative_path, url, download)
            summary['downloaded'] += 1
        else:
            summary['resumed'] += 1
        summary['files'].append(relative_path)
    return summary
