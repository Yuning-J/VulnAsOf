import unittest

from experiments.stage3_inputs import POST_RELEASE
from experiments.stage3_strict_post_release import summarise

PRODUCT = ['a', 'vendor', 'product']
OTHER = ['a', 'vendor', 'other']


def audit_record(cve, day, model, rule, kev=False):
    predictions = {'llm-select': model, 'description-candidates': rule, 'cna-normalised': [],
                   'candidate-top1': [PRODUCT], 'candidate-top20': [PRODUCT, OTHER]}
    return {'cve': cve, 'day': day, 'kev': kev, 'truth_count': 1, 'truth': [PRODUCT], 'predictions': predictions}


class StrictPostReleaseTests(unittest.TestCase):
    def test_release_day_counts_only_under_the_inclusive_boundary(self):
        records = [audit_record('CVE-1', POST_RELEASE, [PRODUCT], [], kev=True),
                   audit_record('CVE-2', POST_RELEASE + 1, [PRODUCT], [PRODUCT], kev=True),
                   audit_record('CVE-3', POST_RELEASE + 2, [OTHER], [PRODUCT]),
                   audit_record('CVE-4', POST_RELEASE - 1, [PRODUCT], [])]

        summary = summarise(records)

        inclusive, strict = summary['from_release_day'], summary['after_release_day']
        self.assertEqual((inclusive['all']['n'], strict['all']['n']), (3, 2))
        self.assertAlmostEqual(inclusive['all']['coverage_delta'], 0.0)
        self.assertAlmostEqual(strict['all']['coverage_delta'], -0.5)
        self.assertEqual(strict['kev']['n'], 1)
        self.assertAlmostEqual(strict['all']['llm-select']['micro_precision'], 0.5)
        self.assertAlmostEqual(strict['all']['candidate-top20']['coverage'], 1.0)
        self.assertAlmostEqual(strict['all']['candidate-top1']['micro_precision'], 1.0)


if __name__ == '__main__':
    unittest.main()
