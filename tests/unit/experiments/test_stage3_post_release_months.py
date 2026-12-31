from datetime import date
import unittest

from experiments.stage3_post_release_months import monthly_summary
from tests.unit.experiments.test_stage3_strict_post_release import OTHER, PRODUCT, audit_record

FIRST_DAY = date(2026, 8, 15).toordinal()


class PostReleaseMonthsTests(unittest.TestCase):
    def test_records_are_scored_within_their_publication_month_and_earlier_days_left_out(self):
        records = [audit_record('CVE-1', FIRST_DAY - 1, [PRODUCT], []),
                   audit_record('CVE-2', FIRST_DAY, [PRODUCT], []),
                   audit_record('CVE-3', date(2026, 8, 31).toordinal(), [PRODUCT], [PRODUCT]),
                   audit_record('CVE-4', date(2026, 9, 1).toordinal(), [OTHER], [PRODUCT])]

        summary = monthly_summary(records, FIRST_DAY)

        self.assertEqual(list(summary), ['2026-08', '2026-09'])
        self.assertEqual((summary['2026-08']['n'], summary['2026-09']['n']), (2, 1))
        self.assertAlmostEqual(summary['2026-08']['coverage_delta'], 0.5)
        self.assertAlmostEqual(summary['2026-09']['coverage_delta'], -1.0)


if __name__ == '__main__':
    unittest.main()
