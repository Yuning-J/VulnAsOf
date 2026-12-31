"""Retrieve paged NVD cvehistory 2.0 in non-overlapping API date windows."""
from datetime import timedelta
import json

from vulnasof.sources.validation import cve_identifier, utc_day


def history_windows(first_day, last_day):
    """Yield inclusive windows of at most 120 UTC calendar days."""
    window_start = first_day
    while window_start <= last_day:
        window_end = min(window_start + timedelta(days=119), last_day)
        yield window_start, window_end
        window_start = window_end + timedelta(days=1)


def history_url(window_start, window_end, start_index):
    return ('https://services.nvd.nist.gov/rest/json/cvehistory/2.0'
            f'?changeStartDate={window_start}T00:00:00.000Z&changeEndDate={window_end}T23:59:59.999Z'
            f'&resultsPerPage=5000&startIndex={start_index}')


def parse_page(content, url, window_start, window_end, start_index, declared_total, change_ids):
    """Validate counts, offsets, dates, and event identity before archiving a page."""
    page = json.loads(content)
    for field in ('startIndex', 'resultsPerPage', 'totalResults'):
        if type(page[field]) is not int or page[field] < 0:
            raise ValueError(f'Invalid NVD {field}: {url}')
    changes = page['cveChanges']
    if not isinstance(changes, list) or page['resultsPerPage'] != len(changes) or len(changes) > 5000:
        raise ValueError(f'NVD page count differs from its events: {url}')
    if page['startIndex'] != start_index:
        raise ValueError(f'NVD page has an unexpected offset: {url}')
    total = page['totalResults']
    if declared_total is not None and total != declared_total:
        raise ValueError(f'NVD window total changed during pagination: {url}')
    if start_index + len(changes) > total:
        raise ValueError(f'NVD page exceeds the declared window total: {url}')
    if not changes and start_index < total:
        raise ValueError(f'NVD window ends short of its declared total: {url}')
    for wrapper in changes:
        change = wrapper['change']
        cve_identifier(change['cveId'])
        event_day = utc_day(change['created'])
        if not window_start.toordinal() <= event_day <= window_end.toordinal():
            raise ValueError(f'NVD event is outside the requested window: {url}')
        change_id = change['cveChangeId']
        if not isinstance(change_id, str) or not change_id or change_id in change_ids:
            raise ValueError(f'NVD change identifier is missing or repeated: {url}')
        change_ids.add(change_id)
    return page


def fetch_history(store, client, first_day, last_day):
    summary = {'downloaded_pages': 0, 'resumed_pages': 0, 'events': 0, 'windows': []}
    for window_start, window_end in history_windows(first_day, last_day):
        start_index = 0
        declared_total = None
        page_count = 0
        change_ids = set()
        while declared_total is None or start_index < declared_total:
            url = history_url(window_start, window_end, start_index)
            relative_path = f'nvd_history/{window_start}_{start_index:07d}.json.gz'
            content = store.read(relative_path, url, compressed=True)
            download = None
            if content is None:
                download = client.get(url, timeout=180, attempts=6, retry_step=20, spacing=6.5)
                content = download.content
            page = parse_page(content, url, window_start, window_end, start_index, declared_total, change_ids)
            if download is not None:
                store.save(relative_path, url, download, compressed=True)
                summary['downloaded_pages'] += 1
            else:
                summary['resumed_pages'] += 1
            declared_total = page['totalResults']
            start_index += len(page['cveChanges'])
            page_count += 1
        if start_index != declared_total:
            raise ValueError(f'NVD saved count differs from the declared total: {window_start}..{window_end}')
        summary['events'] += start_index
        summary['windows'].append({'first_day': str(window_start), 'last_day': str(window_end),
                                   'declared_events': declared_total, 'saved_events': start_index, 'pages': page_count})
    return summary
