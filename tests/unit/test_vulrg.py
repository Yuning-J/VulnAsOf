import unittest

import numpy as np

from vulnasof.policies.vulrg import component_scores, vulrg_priorities
from vulnasof.reevaluation.vector_lookup import vector_values
from vulnasof.signals.vulrg import evidence_component
from support.builders import decision_view, sample_vector


class VulrgTests(unittest.TestCase):
    def test_known_vector_uses_unrounded_exploitability_divided_by_ten(self):
        base, exploitability = vector_values(sample_vector())

        score = component_scores(np.array([exploitability]), np.array([0.0]), np.array([0.0]), 'Z')

        self.assertEqual(base, 9.8)
        self.assertAlmostEqual(exploitability, 3.887042775)
        self.assertAlmostEqual(score[0], 0.11661128325)

    def test_zero_variant_keeps_weights_for_every_missing_pattern(self):
        rows = np.array([[2, .5, 1], [-1, .5, 1], [2, -1, 1], [2, .5, -1],
                         [-1, -1, 1], [-1, .5, -1], [2, -1, -1], [-1, -1, -1]])

        scores = component_scores(rows[:, 0], rows[:, 1], rows[:, 2], 'Z')

        np.testing.assert_allclose(scores, [.56, .50, .36, .26, .30, .20, .06, 0])

    def test_rescaled_variant_uses_present_weights_and_marks_no_components_unscored(self):
        rows = np.array([[2, .5, 1], [-1, .5, 1], [2, -1, 1], [2, .5, -1],
                         [-1, -1, 1], [-1, .5, -1], [2, -1, -1], [-1, -1, -1]])

        scores = component_scores(rows[:, 0], rows[:, 1], rows[:, 2], 'R')

        np.testing.assert_allclose(scores, [.56, .50/.7, .36/.6, .26/.7, 1, .5, .2, -1])

    def test_observed_zero_evidence_counts_as_present_for_rescaling(self):
        scores = component_scores(np.array([-1.0]), np.array([.7]), np.array([0.0]), 'R')

        self.assertAlmostEqual(scores[0], .4)

    def test_invalid_missing_variant_is_rejected(self):
        with self.assertRaises(ValueError):
            component_scores(np.array([1.0]), np.array([.5]), np.array([0.0]), 'other')

    def test_evidence_turns_on_inclusively_on_its_dated_day(self):
        dates = np.array([0, 9, 10, 11])

        before = evidence_component(dates, 9)
        on_day = evidence_component(dates, 10)
        after = evidence_component(dates, 11)

        np.testing.assert_array_equal(before, [0, 1, 0, 0])
        np.testing.assert_array_equal(on_day, [0, 1, 1, 0])
        np.testing.assert_array_equal(after, [0, 1, 1, 1])

    def test_ties_follow_newer_publication_then_identifier_for_both_variants(self):
        view = decision_view()
        view.epss[:] = .5

        priorities = vulrg_priorities(view, np.full(4, 2.0), np.zeros(4))

        for ranking in priorities.values():
            np.testing.assert_array_equal(np.argsort(-ranking), [3, 1, 0, 2])

    def test_rescaled_no_component_row_follows_even_a_scored_zero(self):
        view = decision_view()
        view.epss[:] = -1
        evidence = np.array([0.0, -1, -1, -1])

        ranking = vulrg_priorities(view, np.full(4, -1.0), evidence)['VulRG-R']

        self.assertEqual(int(np.argmax(ranking)), 0)
