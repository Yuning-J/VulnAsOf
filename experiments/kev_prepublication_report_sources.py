"""Check what the earliest inthewild reports behind prepublication KEV evidence point to.

The prepublication count (experiments.kev_prepublication_evidence) rests mostly on inthewild
`exploitation` entries. A catalogue that files published exploit code as exploitation would
inflate that count, so this check reads the reference URL of every inthewild exploitation entry
dated on a case's evidence day and counts those that link to an exploit-code site.
"""
import argparse
import collections
import csv
from pathlib import Path
import re
import sqlite3

from vulnasof.signals.files import write_json

EXPLOIT_CODE_SITES = re.compile(
    r'exploit-db\.com|packetstormsecurity|github\.com|metasploit|sploitus\.com|0day\.today', re.IGNORECASE)
FIRST_YEAR = 2021
LAST_YEAR = 2024


def report_host(url):
    return re.sub(r'^https?://(www\.)?', '', url or '').split('/')[0].lower()


def links_exploit_code(url):
    return url is not None and EXPLOIT_CODE_SITES.search(url) is not None


def read_exploitation_reports(connection):
    """Map CVE to its (UTC day, source, URL) exploitation reports, excluding CISA's mirrored rows.

    CISA rows are excluded here as they are in the release's evidence labels.
    """
    reports = collections.defaultdict(list)
    query = "SELECT id, timeStamp, source, referenceURL FROM exploits WHERE type = 'exploitation' AND source != 'CISA'"
    for cve, timestamp, source, url in connection.execute(query):
        reports[cve].append((timestamp[:10], source, url))
    return reports


def summarise(cases, reports):
    """Summarise the earliest inthewild reports of prepublication cases from FIRST_YEAR to LAST_YEAR."""
    case_count = 0
    inthewild_cases = 0
    exploit_code_cases = []
    first_sources = collections.Counter()
    first_hosts = collections.Counter()
    for case in cases:
        if not FIRST_YEAR <= int(case['nvd_publication_year']) <= LAST_YEAR:
            continue
        case_count += 1
        if 'inthewild' not in case['evidence_sources'].split('+'):
            continue
        inthewild_cases += 1
        same_day_reports = []
        for day, source, url in reports[case['cve']]:
            if day == case['evidence_day']:
                same_day_reports.append((source, url))
        if not same_day_reports:
            raise ValueError(f"{case['cve']} has no inthewild report on its evidence day")
        first_sources[same_day_reports[0][0]] += 1
        first_hosts[report_host(same_day_reports[0][1])] += 1
        if any(links_exploit_code(url) for _source, url in same_day_reports):
            exploit_code_cases.append(case['cve'])
    return {'years': [FIRST_YEAR, LAST_YEAR], 'prepublication_cases_n': case_count,
            'inthewild_cases_n': inthewild_cases, 'exploit_code_link_cases': exploit_code_cases,
            'first_report_sources': dict(first_sources.most_common()),
            'first_report_hosts': dict(first_hosts.most_common(20))}


def count_exploit_code_links(reports):
    """Count all inthewild exploitation reports, and those linking to an exploit-code site."""
    report_count = 0
    exploit_code_reports = []
    for cve, cve_reports in reports.items():
        for day, source, url in cve_reports:
            report_count += 1
            if links_exploit_code(url):
                exploit_code_reports.append({'cve': cve, 'day': day, 'source': source, 'url': url})
    return {'reports_n': report_count, 'exploit_code_link_reports': exploit_code_reports}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inthewild', type=Path, required=True, help='inthewild.db, opened read-only')
    parser.add_argument('--cases', type=Path,
                        default=Path('results/kev_prepublication_evidence/prepublication_cases.csv'))
    parser.add_argument('--destination', type=Path, default=Path('results/kev_prepublication_report_sources'))
    arguments = parser.parse_args()
    arguments.destination.mkdir(parents=True, exist_ok=False)
    connection = sqlite3.connect('file:' + str(arguments.inthewild.resolve()) + '?mode=ro&immutable=1', uri=True)
    try:
        reports = read_exploitation_reports(connection)
    finally:
        connection.close()
    with arguments.cases.open(newline='') as handle:
        cases = list(csv.DictReader(handle))
    summary = {'prepublication_cases': summarise(cases, reports),
               'all_exploitation_reports': count_exploit_code_links(reports)}
    write_json(arguments.destination / 'summary.json', summary)
    print(summary['prepublication_cases'])
    print(summary['all_exploitation_reports'])


if __name__ == '__main__':
    main()
