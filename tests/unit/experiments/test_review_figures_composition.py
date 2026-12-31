from datetime import date
import unittest

from experiments.review_figures_composition import dated_counts, final_counts
from vulnasof.matching.records import ProductRecord

TRIPLES = frozenset({('a', 'acme', 'widget')})


def record(identifier, published, *, kev=0, configurations=(), rejected=0):
    return ProductRecord(0, identifier, published, configurations, [], rejected, [], kev, 0)


class ReviewFigureCompositionTests(unittest.TestCase):
    def test_final_counts_use_window_boundaries_terminal_truth_and_dated_kev(self):
        start = date(2026, 8, 14).toordinal()
        end = start + 4
        records = [
            record('earlier', start - 1, kev=start),
            record('release', start, kev=start + 1),
            record('scored', start + 1, kev=end),
            record('unknown-cna', start + 2, kev=end + 1),
            record('unscored', end, kev=end),
            record('later', end + 1),
        ]
        truth = {'release': TRIPLES, 'scored': TRIPLES, 'unknown-cna': TRIPLES, 'unscored': frozenset()}
        assigners = {'release': ('first', 'Alpha'), 'scored': ('second', 'Beta'),
                     'unscored': ('first', 'Alpha')}

        inclusive, inclusive_ids = final_counts(records, truth, assigners, start, end)
        strict, strict_ids = final_counts(records, truth, assigners, start + 1, end)

        self.assertEqual(inclusive_ids, {'release', 'scored', 'unknown-cna'})
        self.assertEqual(inclusive['cves'], 4)
        self.assertEqual(inclusive['share_with_nvd_vulnerable_triples'], .75)
        self.assertEqual(strict_ids, {'scored', 'unknown-cna'})
        self.assertEqual(strict['cves'], 3)
        self.assertEqual(strict['with_nvd_vulnerable_triples'], 2)
        self.assertEqual(strict['kit']['kev_share'], 2 / 3)
        self.assertEqual(strict['scored']['kev_share'], .5)
        self.assertEqual(strict['scored']['unknown_assigner'], 1)
        beta, alpha = strict['top_cna_assigners']
        self.assertEqual((beta['assigner'], beta['scored_rank'], beta['kit_share'], beta['scored_share']),
                         ('Beta', 1, 1 / 3, .5))
        self.assertEqual((alpha['assigner'], alpha['kit_rank'], alpha['scored_rank'], alpha['scored_share']),
                         ('Alpha', 1, None, 0))

    def test_dated_comparison_uses_day_close_and_keeps_unknowns_in_denominator(self):
        start = date(2025, 8, 15).toordinal()
        end = date(2025, 10, 26).toordinal()
        records = [
            record('early', start - 1, configurations=[(start - 1, TRIPLES)]),
            record('at-cutoff', start, configurations=[(start, frozenset()), (end, TRIPLES)]),
            record('after-cutoff', end, configurations=[(end, None), (end + 1, TRIPLES)]),
            record('rejected', start, configurations=[(start, TRIPLES)], rejected=end),
            record('catalogue-only', end, configurations=[(end, TRIPLES)]),
        ]

        counts = dated_counts(records, {'at-cutoff', 'after-cutoff', 'rejected'}, start, end)

        self.assertEqual(counts['kit'], {
            'first_day': '2025-08-15', 'last_day': '2025-10-26', 'cves': 3,
            'with_nvd_vulnerable_triples': 1, 'share_with_nvd_vulnerable_triples': 1 / 3, 'unknown_nvd_state': 1,
        })
        self.assertEqual(counts['catalogue']['cves'], 4)
        self.assertEqual(counts['catalogue']['share_with_nvd_vulnerable_triples'], .5)


if __name__ == '__main__':
    unittest.main()
