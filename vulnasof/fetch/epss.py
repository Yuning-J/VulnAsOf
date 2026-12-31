"""Retrieve FIRST daily EPSS gzip files in an inclusive UTC date range."""
from datetime import timedelta
import gzip
import io

from vulnasof.sources.validation import utc_day


def validate_epss(content, score_day):
    expanded = gzip.decompress(content).decode('utf-8')
    score_file = io.StringIO(expanded)
    header = score_file.readline().strip()
    if header.startswith('#'):
        metadata = {}
        for field in header.lstrip('#').split(','):
            name, value = field.split(':', 1)
            metadata[name.strip()] = value.strip()
        if not metadata['model_version'] or utc_day(metadata['score_date']) != score_day.toordinal():
            raise ValueError('EPSS metadata differs from the requested day')
        header = score_file.readline().strip()
    if header not in ('cve,epss', 'cve,epss,percentile'):
        raise ValueError(f'Unexpected EPSS header: {header!r}')


def fetch_epss(store, client, first_day, last_day):
    summary = {'downloaded': 0, 'resumed': 0, 'missing_days': []}
    score_day = first_day
    while score_day <= last_day:
        filename = f'epss_scores-{score_day}.csv.gz'
        relative_path = 'epss_daily/' + filename
        url = 'https://epss.empiricalsecurity.com/' + filename
        content = store.read(relative_path, url)
        if content is None:
            download = client.get(url, timeout=60, attempts=8, retry_step=15, spacing=0.4, missing_statuses=(403, 404))
            if download is None:
                summary['missing_days'].append(str(score_day))
            else:
                validate_epss(download.content, score_day)
                store.save(relative_path, url, download)
                summary['downloaded'] += 1
        else:
            validate_epss(content, score_day)
            summary['resumed'] += 1
        score_day += timedelta(days=1)
    return summary
