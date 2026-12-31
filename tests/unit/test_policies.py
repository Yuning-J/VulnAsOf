import ast
from pathlib import Path
import unittest

import numpy as np

from vulnasof.policies.ranking import decision_priorities, random_columns, top_columns
from vulnasof.reference.ranking import oracle_order
from support.builders import decision_view


class PolicyTests(unittest.TestCase):
    def test_missing_scores_rank_last(self):
        view = decision_view()

        priorities = decision_priorities(view, 3, 9.0)
        order = top_columns(priorities['EPSS'], np.arange(4), 3)

        self.assertNotIn(3, order)

    def test_equal_scores_use_newer_publication_then_lexical_identifier(self):
        view = decision_view()
        view.epss[:] = 0.5

        priorities = decision_priorities(view, 3, 9.0)['EPSS']
        order = np.argsort(-priorities)

        np.testing.assert_array_equal(order, [3, 1, 0, 2])

    def test_two_tier_includes_age_three_and_score_nine_boundaries(self):
        view = decision_view()

        priorities = decision_priorities(view, 3, 9.0)['Two-tier']
        order = np.argsort(-priorities)

        np.testing.assert_array_equal(order, [1, 0, 2, 3])

    def test_kev_first_uses_only_visible_membership(self):
        view = decision_view()

        priorities = decision_priorities(view, 3, 9.0)['KEV-first-Two-tier']

        self.assertEqual(int(np.argmax(priorities)), 3)

    def test_ssvc_equal_points_use_standard_publication_ties(self):
        view = decision_view()

        priorities = decision_priorities(view, 3, 9.0)['SSVC']

        self.assertEqual(int(np.argmax(priorities)), 3)

    def test_oracle_uses_label_day_then_epss_then_standard_ties(self):
        view = decision_view()
        labels = np.array([20, 20, 20, 0])

        order = oracle_order(view, np.arange(4), labels)

        np.testing.assert_array_equal(order, [2, 1, 0, 3])

    def test_policy_imports_cannot_reach_labels_or_reference(self):
        directory = Path(__file__).resolve().parents[2] / 'vulnasof' / 'policies'

        for path in directory.rglob('*.py'):
            syntax = ast.parse(path.read_text())
            for node in ast.walk(syntax):
                imports = []
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.append(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    if node.level:
                        module = 'vulnasof.policies'.split('.')
                        prefix = module[:len(module) - node.level + 1]
                        if node.module:
                            prefix.append(node.module)
                        imports.append('.'.join(prefix))
                        for alias in node.names:
                            imports.append('.'.join(prefix + [alias.name]))
                    else:
                        imports.append(node.module or '')
                        for alias in node.names:
                            imports.append((node.module or '') + '.' + alias.name)
                for module_name in imports:
                    self.assertFalse(module_name == 'vulnasof.labels' or module_name.startswith('vulnasof.labels.') or module_name == 'vulnasof.reference' or module_name.startswith('vulnasof.reference.'), f'{path}: {module_name}')

    def test_random_selection_is_reproducible_for_the_same_seed(self):
        view = decision_view()
        first_generator = np.random.default_rng(17)
        second_generator = np.random.default_rng(17)

        first = random_columns(view.columns, 2, first_generator)
        second = random_columns(view.columns, 2, second_generator)

        np.testing.assert_array_equal(first, second)
        self.assertEqual(len(np.unique(first)), 2)

    def test_decision_view_exposes_ssvc_components_without_future_assessments(self):
        view = decision_view()
        view.ssvc[:] = [35, 22, 13, 0]

        exploitation = view.exploitation
        automatable = view.automatable
        impact = view.technical_impact

        np.testing.assert_array_equal(exploitation, ['active', 'poc', 'none', ''])
        np.testing.assert_array_equal(automatable, ['yes', 'no', 'no', ''])
        np.testing.assert_array_equal(impact, ['total', 'partial', 'partial', ''])

    def test_ssvc_then_epss_uses_epss_before_publication_on_equal_points(self):
        view = decision_view()

        priorities = decision_priorities(view, 3, 9.0)['SSVC-then-EPSS']

        self.assertEqual(int(np.argmax(priorities)), 2)

    def test_ssvc_then_epss_keeps_higher_ssvc_points_ahead_of_higher_epss(self):
        view = decision_view()
        view.ssvc[0] = 1

        priorities = decision_priorities(view, 3, 9.0)['SSVC-then-EPSS']

        self.assertEqual(int(np.argmax(priorities)), 0)

    def test_ssvc_then_epss_uses_ordinary_ties_when_both_signals_tie(self):
        view = decision_view()
        view.epss[:] = 0.5

        priorities = decision_priorities(view, 3, 9.0)['SSVC-then-EPSS']

        np.testing.assert_array_equal(np.argsort(-priorities), [3, 1, 0, 2])
