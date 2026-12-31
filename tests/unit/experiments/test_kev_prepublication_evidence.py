from datetime import date
import unittest

from experiments.kev_prepublication_evidence import EVIDENCE_SOURCES, earliest_evidence, kev_cases, summarise

PUBLISHED = date(2024, 5, 10).toordinal()


def label(cve, kev='2024-06-01', **source_days):
    row = {'cve': cve, 'kev': kev}
    for source in EVIDENCE_SOURCES:
        row[source] = source_days.get(source)
    return row


class KevPrepublicationEvidenceTests(unittest.TestCase):
    def test_earliest_evidence_keeps_every_source_tied_on_the_first_day(self):
        day, sources = earliest_evidence(label('CVE-1', inthewild='2024-05-01', msrc='2024-05-01',
                                               adp_active='2024-05-20'))

        self.assertEqual(day, date(2024, 5, 1).toordinal())
        self.assertEqual(sources, ('msrc', 'inthewild'))

    def test_summary_counts_only_evidence_strictly_before_publication(self):
        labels = [label('CVE-1', inthewild='2024-05-01'), label('CVE-2', msrc='2024-05-10'),
                  label('CVE-3', adp_active='2024-06-01'), label('CVE-4')]
        cases = list(kev_cases(labels, [PUBLISHED] * 4, [None] * 4, [False] * 4))

        summary = summarise(cases, 'nvd_published')

        self.assertEqual(summary['kev_n'], 4)
        self.assertEqual(summary['prepublication_n'], 1)
        self.assertEqual(summary['lead_quartiles_days'], [9.0, 9.0, 9.0])
        self.assertEqual(summary['prepublication_by_source']['inthewild'], 1)
        self.assertEqual(summary['prepublication_by_source']['msrc'], 0)

    def test_cases_skip_non_kev_and_terminally_rejected_cves(self):
        labels = [label('CVE-1', kev=None, inthewild='2024-05-01'), label('CVE-2', inthewild='2024-05-01')]

        cases = list(kev_cases(labels, [PUBLISHED] * 2, [None] * 2, [False, True]))

        self.assertEqual(cases, [])

    def test_secondary_reference_skips_cves_without_a_record_publication_day(self):
        labels = [label('CVE-1', inthewild='2024-05-01'), label('CVE-2', inthewild='2024-05-01')]
        cases = list(kev_cases(labels, [PUBLISHED] * 2, [PUBLISHED - 20, None], [False, False]))

        summary = summarise(cases, 'record_published')

        self.assertEqual(summary['kev_n'], 1)
        self.assertEqual(summary['prepublication_n'], 0)


if __name__ == '__main__':
    unittest.main()
