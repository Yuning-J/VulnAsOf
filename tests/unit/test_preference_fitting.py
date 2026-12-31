"""Training transforms and proper treatment of tied prediction scores."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import numpy as np

from vulnasof.preferences.fitting import fit_logistic, metrics, predict_linear, sigmoid
from vulnasof.preferences.reader import read_annual_preferences
from vulnasof.signals.files import write_json


class PreferenceFittingTests(unittest.TestCase):
    def test_missing_values_use_training_median_and_continuous_training_scale(self):
        vectors = [[0, None, 1], [1, None, 3], [None, None, 5], [1, None, None]]
        outcomes = np.array([0, 0, 1, 1])

        fit = fit_logistic(vectors, outcomes, np.array([100, 101, 102, 103]), np.array([280, 281, 282, 283]))

        self.assertEqual(fit['fill'], [1, 0, 3])
        self.assertEqual(fit['center'], [0, 0, 3])
        self.assertAlmostEqual(fit['scale'][-1], np.sqrt(2))
        self.assertEqual(fit['scale'][:2], [1, 1])
        self.assertLess(fit['gradient_max_abs'], 1e-9)
        self.assertTrue(np.all(np.isfinite(predict_linear([[None, None, None]], fit))))

    def test_constant_prediction_auc_is_half_and_ap_is_prevalence(self):
        diagnostics = metrics(np.array([1, 0, 0, 0]), np.zeros(4))

        self.assertEqual(diagnostics['auc'], .5)
        self.assertEqual(diagnostics['average_precision'], .25)
        self.assertAlmostEqual(diagnostics['log_likelihood_per_cve'], -np.log(2))

    def test_perfect_prediction_ranking_has_unit_auc_and_ap(self):
        diagnostics = metrics(np.array([0, 1, 0, 1]), np.array([0, 2, 1, 3]))

        self.assertEqual(diagnostics['auc'], 1)
        self.assertEqual(diagnostics['average_precision'], 1)

    def test_extreme_logits_have_finite_probabilities(self):
        probabilities = sigmoid(np.array([-1000, 0, 1000]))

        self.assertEqual(probabilities.tolist(), [0, .5, 1])

    def test_consumer_refuses_empty_source_commit(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'annual.json'
            write_json(path, {'schema': 1, 'provider': 'Yuning-J/VulnAsOf', 'source_commit': ''})

            with self.assertRaisesRegex(ValueError, 'source_commit'):
                read_annual_preferences(path)

    def test_consumer_preserves_null_prior_and_cross_year_followup(self):
        fit = {'intercept': 0, 'coefficients': [1], 'fill': [0], 'center': [0], 'scale': [1],
               'first_publication': '2021-04-14', 'last_publication': '2021-12-31',
               'last_outcome_observed': '2022-06-29', 'last_followup': '2022-06-29',
               'output_transform': 'logistic_probability'}
        document = {'schema': 1, 'provider': 'Yuning-J/VulnAsOf', 'source_commit': 'a' * 40, 'features': ['x'],
                    'years': [{'year': 2021, 'current': fit, 'prior': None, 'prior_reason': 'no eligible observations'}]}
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'annual.json'
            write_json(path, document)

            loaded = read_annual_preferences(path)

        self.assertIsNone(loaded['years'][0]['prior'])
        self.assertEqual(loaded['years'][0]['current']['last_outcome_observed'], '2022-06-29')
