from datetime import date
import json
from pathlib import Path
import tempfile
import unittest

from vulnasof.prospective.enrolment import analysis_day, count_enrolment, count_local
from vulnasof.prospective.freeze import frozen_parameters
from support.cli import run_cli
from support.feed_builders import write_feeds


class EnrolmentTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.freeze = date(2023, 12, 31).toordinal()

    def test_inclusive_followup_and_strict_addressability_and_cohort_boundaries(self):
        publications = {'same': self.freeze + 1, 'last': self.freeze + 1, 'late': self.freeze + 1,
                        'old': self.freeze, 'incomplete': self.freeze + 2}
        listings = {'same': self.freeze + 1, 'last': self.freeze + 61, 'late': self.freeze + 62,
                    'old': self.freeze + 2, 'incomplete': self.freeze + 3}

        count = count_enrolment(publications, listings, self.freeze, self.freeze + 61)

        self.assertEqual(count['identifiers'], ['last'])

    def test_count_ignores_every_non_publication_cve_field_and_non_date_kev_field(self):
        cve = {'id': 'CVE-2024-0001', 'published': '2024-01-01'}
        write_feeds(self.root / 'minimal', [cve])
        changed = dict(cve)
        for field in ('lastModified', 'vulnStatus', 'metrics', 'descriptions', 'weaknesses', 'sourceIdentifier',
                      'references', 'cveTags', 'configurations', 'vendorComments', 'ssvc'):
            changed[field] = {'invalid_for_normalization': [None, False, 'ignored']}
        write_feeds(self.root / 'changed', [changed])
        kev = self.root / 'kev.csv'
        kev.write_text('cveID,dateAdded,vendorProject,notes\nCVE-2024-0001,2024-01-02,ignored,ignored\n')

        minimal = count_local(self.root / 'minimal', kev, self.freeze, self.freeze + 61)
        altered = count_local(self.root / 'changed', kev, self.freeze, self.freeze + 61)

        self.assertEqual(minimal['addressable_complete_kev_cves'], 1)
        self.assertEqual(altered, minimal)

    def test_modified_feed_publication_wins_and_future_listings_are_invisible(self):
        identifier = 'CVE-2024-0001'
        write_feeds(self.root / 'feeds', [{'id': identifier, 'published': '2023-12-31'}],
                    [{'id': identifier, 'published': '2024-01-01'}])
        kev = self.root / 'kev.csv'
        kev.write_text(f'cveID,dateAdded\n{identifier},2024-01-02\nCVE-2024-0002,2025-01-01\n')

        count = count_local(self.root / 'feeds', kev, self.freeze, self.freeze + 61)

        self.assertEqual(count['identifiers'], [identifier])

    def test_count_cli_prints_and_writes_the_same_count(self):
        write_feeds(self.root / 'feeds', [{'id': 'CVE-2024-0001', 'published': '2024-01-01'}])
        kev = self.root / 'kev.csv'
        kev.write_text('cveID,dateAdded\nCVE-2024-0001,2024-01-02\n')
        output = self.root / 'count.json'

        command = run_cli('experiments.count_enrolment', ['--freeze-day', '2023-12-31',
                          '--counting-day', '2024-03-01', '--feeds', self.root / 'feeds', '--kev', kev, '--output', output])

        self.assertEqual(json.loads(command.stdout), json.loads(output.read_text()))
        self.assertEqual(json.loads(output.read_text())['addressable_complete_kev_cves'], 1)

    def test_count_cli_handles_multiple_dates_without_leaking_later_listings(self):
        write_feeds(self.root / 'feeds', [{'id': 'CVE-2024-0001', 'published': '2024-01-01'}])
        kev = self.root / 'kev.csv'
        kev.write_text('cveID,dateAdded\nCVE-2024-0001,2024-02-15\n')
        output = self.root / 'counts.json'

        run_cli('experiments.count_enrolment', ['--freeze-day', '2023-12-31', '--counting-day',
                '2024-02-14', '2024-03-01', '--feeds', self.root / 'feeds', '--kev', kev, '--output', output])

        counts = json.loads(output.read_text())
        self.assertEqual(counts[0]['addressable_complete_kev_cves'], 0)
        self.assertEqual(counts[1]['addressable_complete_kev_cves'], 1)

    def test_daily_trigger_waits_until_day_120_and_stops_at_240(self):
        first = self.freeze + 1
        parameters = frozen_parameters()
        for publication_offset, labels, expected_offset in ((0, {'cve': first + 1}, 120),
                                                           (70, {'cve': first + 80}, 130), (0, {}, 240)):
            with self.subTest(expected_offset=expected_offset):
                rule = dict(parameters['analysis_day_rule'], target=1)
                trigger, count = analysis_day({'cve': first + publication_offset}, labels, self.freeze, rule, 60)

                self.assertEqual(trigger, first + expected_offset)

    def test_counting_on_freeze_day_refuses(self):
        with self.assertRaisesRegex(ValueError, 'after the freeze'):
            count_enrolment({}, {}, self.freeze, self.freeze)
