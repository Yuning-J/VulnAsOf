import sqlite3
import unittest

from experiments.kev_prepublication_report_sources import (count_exploit_code_links, read_exploitation_reports,
                                                           summarise)


def inthewild_connection(rows):
    connection = sqlite3.connect(':memory:')
    connection.execute('CREATE TABLE exploits (id TEXT, timeStamp TEXT, source TEXT, referenceURL TEXT, type TEXT)')
    connection.executemany('INSERT INTO exploits VALUES (?, ?, ?, ?, ?)', rows)
    return connection


def case(cve, evidence_day, year='2022', sources='inthewild'):
    return {'cve': cve, 'nvd_publication_year': year, 'evidence_day': evidence_day, 'evidence_sources': sources}


class KevPrepublicationReportSourcesTests(unittest.TestCase):
    def test_reader_keeps_only_non_cisa_exploitation_entries(self):
        connection = inthewild_connection([
            ('CVE-1', '2022-01-02T00:00:00.000Z', 'Apple', 'https://support.apple.com/x', 'exploitation'),
            ('CVE-1', '2022-01-01T00:00:00.000Z', 'Github', 'https://github.com/poc', 'exploit'),
            ('CVE-1', '2022-01-01T00:00:00.000Z', 'CISA', 'https://cisa.gov/kev', 'exploitation')])

        reports = read_exploitation_reports(connection)

        self.assertEqual(dict(reports), {'CVE-1': [('2022-01-02', 'Apple', 'https://support.apple.com/x')]})

    def test_summary_flags_cases_whose_evidence_day_report_links_exploit_code(self):
        reports = {'CVE-1': [('2022-01-02', 'Apple', 'https://support.apple.com/x')],
                   'CVE-2': [('2022-03-01', 'API', 'https://www.exploit-db.com/exploits/1'),
                             ('2022-04-01', 'API', 'https://vendor.example/advisory')]}
        cases = [case('CVE-1', '2022-01-02'), case('CVE-2', '2022-03-01'),
                 case('CVE-3', '2022-05-01', sources='msrc'), case('CVE-4', '2025-01-01', year='2025')]

        summary = summarise(cases, reports)

        self.assertEqual(summary['prepublication_cases_n'], 3)
        self.assertEqual(summary['inthewild_cases_n'], 2)
        self.assertEqual(summary['exploit_code_link_cases'], ['CVE-2'])
        self.assertEqual(summary['first_report_hosts'], {'support.apple.com': 1, 'exploit-db.com': 1})

    def test_summary_rejects_a_case_without_a_report_on_its_evidence_day(self):
        reports = {'CVE-1': [('2022-01-03', 'Apple', 'https://support.apple.com/x')]}

        with self.assertRaises(ValueError):
            summarise([case('CVE-1', '2022-01-02')], reports)

    def test_link_count_covers_every_report(self):
        reports = {'CVE-1': [('2022-01-02', 'Apple', 'https://support.apple.com/x')],
                   'CVE-2': [('2016-10-18', 'Google-sheet', 'https://github.com/dirtycow/wiki')]}

        counts = count_exploit_code_links(reports)

        self.assertEqual(counts['reports_n'], 2)
        self.assertEqual([report['cve'] for report in counts['exploit_code_link_reports']], ['CVE-2'])


if __name__ == '__main__':
    unittest.main()
