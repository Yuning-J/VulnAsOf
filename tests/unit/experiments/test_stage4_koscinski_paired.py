import io
import unittest

from experiments.stage4_koscinski_paired import read_single_day_scores, summarise

HEADER = 'variant,cve,label_day,observed_days,max_or_last_epss,outside_archive\n'


def scores_csv(rows):
    lines = [HEADER]
    for variant, cve, day, score, outside in rows:
        lines.append(f'{variant},{cve},{day},1,{score},{outside}\n')
    return io.StringIO(''.join(lines))


class KoscinskiPairedTests(unittest.TestCase):
    def test_summary_separates_unscored_cves_from_low_scores(self):
        handle = scores_csv([
            ('monthly_kev', 'CVE-1', '2022-01-01', 0.9, False),
            ('daily_pre_kev', 'CVE-1', '2022-01-01', 0.9, False),
            ('daily_pre_evidence', 'CVE-1', '2021-06-01', 0.6, False),
            ('daily_pre_kev', 'CVE-2', '2022-02-01', 0.7, False),
            ('daily_pre_evidence', 'CVE-2', '2022-01-01', 0.1, False),
            ('daily_pre_kev', 'CVE-3', '2022-03-01', 0.8, False),
            ('daily_pre_evidence', 'CVE-3', '2021-01-01', -1.0, True),
            ('daily_pre_kev', 'CVE-4', '2022-04-01', 0.6, False),
            ('daily_pre_evidence', 'CVE-4', '2022-03-01', -1.0, False),
            ('daily_pre_kev', 'CVE-5', '2025-01-01', 0.9, False),
            ('daily_pre_evidence', 'CVE-5', '2024-12-30', 0.9, False)])

        summary = summarise(read_single_day_scores(handle), '2024-12-03', 4)

        self.assertEqual(summary['above_before_listing'], 4)
        self.assertEqual(summary['above_before_evidence'], 1)
        self.assertEqual(summary['unscored_before_evidence_outside_archive'], 1)
        self.assertEqual(summary['unscored_before_evidence_in_archive'], 1)
        self.assertEqual(summary['scored_both_n'], 2)
        self.assertEqual(summary['scored_both_above_before_listing'], 2)
        self.assertEqual(summary['scored_both_above_before_evidence'], 1)

    def test_summary_rejects_a_cohort_of_the_wrong_size(self):
        handle = scores_csv([('daily_pre_kev', 'CVE-1', '2022-01-01', 0.9, False),
                             ('daily_pre_evidence', 'CVE-1', '2021-06-01', 0.6, False)])

        with self.assertRaises(ValueError):
            summarise(read_single_day_scores(handle), '2024-12-03', 4)


if __name__ == '__main__':
    unittest.main()
