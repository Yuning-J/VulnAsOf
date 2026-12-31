"""Deterministic C=1 logistic regression and held-year ranking diagnostics."""
from datetime import date

import numpy as np


def sigmoid(linear):
    probability = np.exp(-np.abs(linear))
    return np.where(linear >= 0, 1 / (1 + probability), probability / (1 + probability))


def transform(vectors, fit):
    """Apply training-only median fills and the exported affine transform."""
    numeric = np.asarray(vectors, dtype=float)
    return (np.where(np.isnan(numeric), fit['fill'], numeric) - fit['center']) / fit['scale']


def fit_logistic(vectors, outcomes, publications, visibility):
    """Minimise summed logistic loss + ||coefficients||²/2, intercept unpenalised.

    Binary columns retain unit scale; the final continuous column is standardised
    after median imputation. All-missing training columns use the declared zero
    fallback. Newton iterations stop at an absolute coefficient step below 1e-12.
    """
    numeric = np.asarray(vectors, dtype=float)
    fills = np.zeros(numeric.shape[1])
    all_missing = []
    for column in range(numeric.shape[1]):
        known = numeric[:, column][~np.isnan(numeric[:, column])]
        if len(known):
            fills[column] = np.median(known)
        else:
            all_missing.append(column)
    imputed = np.where(np.isnan(numeric), fills, numeric)
    center = np.zeros(numeric.shape[1])
    scale = np.ones(numeric.shape[1])
    center[-1] = imputed[:, -1].mean()
    scale[-1] = imputed[:, -1].std() or 1.0
    design = np.column_stack((np.ones(len(numeric)), (imputed - center) / scale))
    weights = np.zeros(design.shape[1])
    weights[0] = np.log(outcomes.mean() / (1 - outcomes.mean()))
    penalty = np.eye(len(weights))
    penalty[0, 0] = 0
    for iteration in range(100):
        linear = design @ weights
        probabilities = sigmoid(linear)
        gradient = design.T @ (probabilities - outcomes) + penalty @ weights
        hessian = design.T @ ((probabilities * (1 - probabilities))[:, None] * design) + penalty
        step = np.linalg.solve(hessian, gradient)
        if np.max(np.abs(step)) < 1e-12:
            break
        objective = np.logaddexp(0, linear).sum() - outcomes @ linear + .5 * weights @ penalty @ weights
        fraction = 1.0
        while fraction >= 2 ** -30:
            candidate = weights - fraction * step
            candidate_linear = design @ candidate
            candidate_loss = np.logaddexp(0, candidate_linear).sum() - outcomes @ candidate_linear + .5 * candidate @ penalty @ candidate
            if candidate_loss <= objective + 1e-10:
                break
            fraction /= 2
        weights = candidate
    else:
        raise RuntimeError('Logistic regression did not converge')
    return {'intercept': float(weights[0]), 'coefficients': weights[1:].tolist(),
            'fill': fills.tolist(), 'center': center.tolist(), 'scale': scale.tolist(),
            'sample_size': len(outcomes), 'positives': int(outcomes.sum()),
            'first_publication': date.fromordinal(int(publications.min())).isoformat(),
            'last_publication': date.fromordinal(int(publications.max())).isoformat(),
            'last_outcome_observed': date.fromordinal(int(visibility.max())).isoformat(),
            'output_transform': 'logistic_probability', 'C': 1, 'penalty': 'l2',
            'all_missing_fill_zero_columns': all_missing, 'iterations': iteration + 1,
            'gradient_max_abs': float(np.max(np.abs(gradient)))}


def metrics(outcomes, linear):
    """Log likelihood/CVE, tie-aware ROC AUC and non-interpolated AP."""
    count = len(outcomes)
    positives = int(outcomes.sum())
    order = np.argsort(linear, kind='stable')
    scores = linear[order]
    labels = outcomes[order]
    boundaries = np.r_[0, np.flatnonzero(scores[1:] != scores[:-1]) + 1, count]
    concordance = 0.0
    negatives_before = 0
    average_precision = 0.0
    positives_above = positives
    for start, end in zip(boundaries[:-1], boundaries[1:]):
        group_positive = int(labels[start:end].sum())
        group_negative = int(end - start) - group_positive
        concordance += group_positive * (negatives_before + .5 * group_negative)
        average_precision += group_positive / positives * positives_above / (count - start)
        positives_above -= group_positive
        negatives_before += group_negative
    return {'log_likelihood_per_cve': float(np.mean(outcomes * linear - np.logaddexp(0, linear))),
            'auc': concordance / (positives * (count - positives)),
            'average_precision': average_precision}


def predict_linear(vectors, fit):
    return fit['intercept'] + transform(vectors, fit) @ np.asarray(fit['coefficients'])
