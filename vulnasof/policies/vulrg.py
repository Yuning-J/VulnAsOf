"""Fixed VulRG component rule, with explicit missing-input conventions."""
import numpy as np

from vulnasof.policies.ranking import publication_priority, score_priority


def component_scores(exploitability, epss, evidence, variant):
    """Score aligned arrays; negative components are missing, including evidence.

    The revised paper's Equation (7) divides CVSS likelihood by 10.
    R returns -1 for an entirely missing row, below any nonnegative score.
    """
    components = np.column_stack((exploitability / 10, epss, evidence))
    present = components >= 0
    weights = np.array([0.3, 0.4, 0.3])
    numerator = (np.where(present, components, 0) * weights).sum(axis=1)
    if variant == 'Z':
        return numerator
    if variant != 'R':
        raise ValueError('VulRG variant must be Z or R')
    denominator = (present * weights).sum(axis=1)
    return np.divide(numerator, denominator, out=np.full(len(numerator), -1.0), where=denominator > 0)


def vulrg_priorities(view, exploitability, evidence):
    """Use ordinary replay publication/identifier ties for both fixed variants."""
    priorities = {}
    ties = publication_priority(view)
    for variant in ('Z', 'R'):
        scores = component_scores(exploitability, view.epss.astype(float), evidence, variant)
        priorities['VulRG-' + variant] = score_priority(scores, ties)
    return priorities
