"""Retrieve replay inputs with an explicit upper bound on the requested period."""
import argparse
from datetime import date, datetime, timezone
from functools import partial
from pathlib import Path
import sys
from time import sleep
from urllib.request import urlopen

from vulnasof.fetch.client import FetchClient
from vulnasof.fetch.epss import fetch_epss
from vulnasof.fetch.history import fetch_history
from vulnasof.fetch.http import get_http_reply
from vulnasof.fetch.kev import fetch_kev
from vulnasof.fetch.nvd_feeds import fetch_nvd_feeds
from vulnasof.fetch.provenance import ProvenanceStore
from vulnasof.signals.files import write_json


def utc_now():
    return datetime.now(timezone.utc)


def fetch_inputs(arguments, transport, clock, sleep_function):
    """Parse arguments, guard the date range, and retrieve selected sources.

    Tests supply all external I/O and time dependencies. The guard runs before
    creating the output directory, reading the clock, or requesting any URL.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--start', type=date.fromisoformat, required=True)
    parser.add_argument('--end', type=date.fromisoformat, required=True)
    parser.add_argument('--latest-allowed-day', type=date.fromisoformat, required=True)
    parser.add_argument('--sources', nargs='+', choices=('epss', 'nvd-history', 'kev', 'nvd-feeds'), required=True)
    parser.add_argument('--nvd-first-year', type=int, default=2002)
    options = parser.parse_args(arguments)
    if options.start > options.end:
        parser.error('--start must not be after --end')
    if options.end > options.latest_allowed_day:
        parser.error('--end exceeds --latest-allowed-day')
    if len(set(options.sources)) != len(options.sources):
        parser.error('Sources must not be repeated')
    client = FetchClient(transport, clock, sleep_function)
    if 'kev' in options.sources and client.now().date() > options.latest_allowed_day:
        parser.error('Current KEV retrieval day exceeds --latest-allowed-day; the endpoint is not a historical archive')
    if 'nvd-feeds' in options.sources and client.now().date() > options.latest_allowed_day:
        parser.error('Current NVD feed retrieval day exceeds --latest-allowed-day; the endpoint is not a historical archive')
    store = ProvenanceStore(options.output)
    summary = {'first_day': str(options.start), 'last_day': str(options.end),
               'latest_allowed_day': str(options.latest_allowed_day), 'sources': {}}
    for source in options.sources:
        if source == 'epss':
            summary['sources'][source] = fetch_epss(store, client, options.start, options.end)
        elif source == 'nvd-history':
            summary['sources'][source] = fetch_history(store, client, options.start, options.end)
        elif source == 'nvd-feeds':
            summary['sources'][source] = fetch_nvd_feeds(store, client, options.latest_allowed_day, options.nvd_first_year)
        else:
            summary['sources'][source] = fetch_kev(store, client, options.latest_allowed_day)
    write_json(options.output / 'fetch_summary.json', summary)
    return summary


def main():
    transport = partial(get_http_reply, open_url=urlopen)
    fetch_inputs(sys.argv[1:], transport, utc_now, sleep)


if __name__ == '__main__':
    main()
