"""Hand-calculated paired contrasts and an offline check against the archived study."""
import unittest

import numpy as np

from experiments import cve_level_inference as inference


def add_pair(indicators, inventory, cve, hits, arms=inference.ARMS):
    for arm, hit in zip(arms, hits, strict=True):
        key = inference.PRIMARY, inventory, arm
        indicators.setdefault(key, {})[cve] = (1, '2024', hit)


def shared_cve_fixture():
    indicators = {}
    # X occurs in both inventories, while Y and Z occur only in A.
    add_pair(indicators, 'B', 'X', (0, 1, 0, 1, 1, 0))
    add_pair(indicators, 'A', 'Z', (0, 0, 0, 0, 1, 0))
    add_pair(indicators, 'A', 'Y', (1, 0, 1, 0, 1, 0))
    add_pair(indicators, 'A', 'X', (0, 0, 0, 1, 0, 1))
    return indicators


class CveInferenceTests(unittest.TestCase):
    def setUp(self):
        self.cves, self.pairs, self.metrics, self.differences = inference.paired_contrasts(shared_cve_fixture())

    def test_full_data_weights_inventories_and_pairs_differently(self):
        points, size = inference.estimate(self.pairs, self.differences, np.ones(3, dtype=int))
        self.assertEqual(size, 2)
        np.testing.assert_allclose(points[0], [1/2, 2/3, -1/3, -1])
        np.testing.assert_allclose(points[1], [1/4, 1/2, 0, -1/2])

    def test_interaction_is_formed_before_the_median(self):
        indicators = {}
        for inventory, dated, snapshot in (('A', 0, 0), ('B', 0, 1), ('C', 1, 1)):
            add_pair(indicators, inventory, 'X', (0, 0, 1, 1, dated, snapshot))
        _, pairs, _, differences = inference.paired_contrasts(indicators)
        points, _ = inference.estimate(pairs, differences, np.array([1]))
        np.testing.assert_array_equal(points[0], [1, 0, 1, 0])
        self.assertAlmostEqual(points[1, 3], 1/3)

    def test_seeded_draws_repeat_every_pair_of_the_same_cve(self):
        self.assertEqual(self.cves, ['X', 'Y', 'Z'])
        draws, sizes = inference.cluster_bootstrap(self.pairs, self.differences, 3, 20261224)
        # XZX gives A three pairs and B two. YZY drops B. YXZ recovers the full data.
        np.testing.assert_array_equal(sizes, [2, 1, 2])
        np.testing.assert_allclose(draws[0, 0], [5/6, 2/3, -1/6, -5/6])
        np.testing.assert_allclose(draws[0, 1], [4/5, 3/5, 0, -3/5])
        np.testing.assert_allclose(draws[2, 1], [1/4, 1/2, 0, -1/2])

    def test_empty_inventory_drops_only_from_that_draw(self):
        draws, sizes = inference.cluster_bootstrap(self.pairs, self.differences, 3, 20261224)
        np.testing.assert_allclose(draws[1, 0], [-2/3, 1/3, 0, -1/3])
        np.testing.assert_array_equal(draws[1, 0], draws[1, 1])
        self.assertEqual(np.count_nonzero(sizes < 2), 1)
        with self.assertRaisesRegex(ValueError, 'No addressable pair'):
            inference.estimate(self.pairs, self.differences, np.zeros(3, dtype=int))

    def test_percentiles_and_strictly_positive_shares_keep_zero_draws(self):
        metric = self.metrics[0]
        draws = np.array([[[-1], [0]], [[0], [0]], [[1], [1]]])
        rows = inference.bootstrap_rows([metric], draws[1], {metric: (0, -10, 10)}, draws,
                                        np.array([2, 1, 2]), 2, 42)
        self.assertEqual(rows[0][4:10], (-95, 95, 1, 1, 1, 1/3))
        self.assertEqual(rows[1][6:10], (1, 2, 0, 1/3))
        self.assertEqual(rows[0][10:], (3, 42, 1, 1, -10, 10))
        self.assertEqual(rows[1][-2:], ('', ''))

    def test_leave_one_out_removes_whole_clusters_and_restores_previous_ones(self):
        estimates = inference.leave_one_out(self.pairs, self.differences)
        np.testing.assert_allclose(estimates[:, 0, 0], [-1/2, 3/4, 1/2])
        np.testing.assert_allclose(estimates[:, 1, 0], [-1/2, 2/3, 1/3])
        rows, detail = inference.omission_rows(self.cves, self.pairs.sum(axis=0), self.metrics, estimates)
        self.assertEqual(rows[1][4:7], ('X', 2, 1))
        self.assertEqual(rows[1][8:], ('Y', 1, 1))
        self.assertEqual(len(detail), 3 * 4 * 2)

    def test_missing_snapshot_terminal_does_not_get_an_oracle_substitute(self):
        indicators = shared_cve_fixture()
        for inventory, cve in (('A', 'X'), ('B', 'X'), ('A', 'Y'), ('A', 'Z')):
            add_pair(indicators, inventory, cve, (0, 0, 0, 1, 0), inference.CVSS_ARMS[:-1])
        _, pairs, metrics, differences = inference.paired_contrasts(indicators)
        self.assertEqual(metrics[4:], [('CVSS-any', 'total'), ('CVSS-any', 'field_timing_r_dated')])
        np.testing.assert_array_equal(differences[:, 4], pairs)
        self.assertFalse(differences[:, 5].any())

    def test_mismatched_roster_fails_before_sampling(self):
        indicators = shared_cve_fixture()
        del indicators[inference.PRIMARY, 'A', inference.ARMS[-1]]['Y']
        with self.assertRaisesRegex(ValueError, 'Addressable pairs differ'):
            inference.paired_contrasts(indicators)

    def test_concentration_counts_shared_pairs_once_per_inventory(self):
        counts = np.arange(1, 13)
        self.assertEqual(inference.concentration(counts), (12, 78, 1, 6.5, 12, 75, 75/78))

    @unittest.skipUnless(inference.INDICATORS.is_file(), 'requires the local primary archive')
    def test_full_archive_reproduces_headlines_and_rejects_any_median_drift(self):
        cves, pairs, metrics, _, points, comparisons = inference.verified_inputs()
        self.assertEqual((len(cves), len(pairs), pairs.sum()), (167, 200, 6261))
        np.testing.assert_array_equal(np.round(100 * points[0], 1), [52.4, 3.1, 21.8, 19.0, 11.0, 5.9])
        np.testing.assert_array_equal(points[1], np.array([3247, 332, 1566, 1234, 662, 469]) / 6261)
        points[0, 0] += 1e-6
        with self.assertRaisesRegex(ValueError, 'Archived median differs'):
            inference.check_medians(metrics, points[0], comparisons)
