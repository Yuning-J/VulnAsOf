"""Per-CVE coverage, censored exposure and listing-lag measurements."""
import numpy as np

from vulnasof.evaluation.cve_outcomes import CveOutcomes


def per_cve_outcomes(remediation_days, label_days, publication_days, last_day):
    """Return named, catalogue-aligned outcomes at a scalar or per-CVE horizon."""
    labelled = (label_days > 0) & (label_days <= last_day)
    addressable = labelled & (label_days > publication_days)
    preempted = addressable & (remediation_days > 0) & (remediation_days < label_days) & (remediation_days <= last_day)
    censored = (remediation_days == 0) | (remediation_days > last_day)
    observed_days = np.where(censored, last_day, remediation_days)
    exposure_days = np.maximum(0, observed_days - label_days)
    return CveOutcomes(labelled=labelled, addressable=addressable, preempted=preempted,
                       exposure_days=exposure_days, censored=censored)


def summarize(remediation_days, label_days, publication_days, last_day, cohort):
    outcomes = per_cve_outcomes(remediation_days, label_days, publication_days, last_day)
    return summarize_outcomes(outcomes, cohort)


def summarize_outcomes(outcomes, cohort):
    selected = cohort & outcomes.labelled
    available = selected & outcomes.addressable
    return {'labelled': int(np.count_nonzero(selected)), 'addressable': int(np.count_nonzero(available)),
            'preempted': int(np.count_nonzero(selected & outcomes.preempted)),
            'coverage': float(np.mean(outcomes.preempted[available])) if np.any(available) else None,
            'mean_exposure': float(np.mean(outcomes.exposure_days[selected])) if np.any(selected) else None,
            'censored': int(np.count_nonzero(selected & outcomes.censored))}


def listing_lag_mask(lags, bucket):
    bounds = {'le_0': (-np.inf, 0), '1_7': (1, 7), '8_30': (8, 30), '31_90': (31, 90), 'gt_90': (91, np.inf)}
    lower, upper = bounds[bucket]
    return (lags >= lower) & (lags <= upper)


def frontier_thresholds(capacities, coverages, thresholds):
    crossings = []
    for threshold in thresholds:
        crossing = None
        for capacity, coverage in zip(capacities, coverages):
            if coverage is not None and coverage >= threshold:
                crossing = capacity
                break
        crossings.append(crossing)
    return crossings


def fixed_followup_outcomes(remediation_days, label_days, publication_days, last_day, followup_days):
    """Evaluate only completed publication-to-day-N observation windows.

    Listings on publication day and on day N are included. Earlier listings and
    listings after day N are outside the observation interval. Exposure ends at
    each CVE's own follow-up end, including when remediation is still pending.
    """
    if followup_days <= 0:
        raise ValueError('Follow-up days must be positive')
    followup_ends = publication_days + followup_days
    complete = followup_ends <= last_day
    in_window = complete & (label_days >= publication_days) & (label_days <= followup_ends)
    observed_labels = np.where(in_window, label_days, 0)
    return per_cve_outcomes(remediation_days, observed_labels, publication_days, followup_ends)


def summarize_fixed_followup(remediation_days, label_days, publication_days, last_day, cohort, followup_days):
    outcomes = fixed_followup_outcomes(remediation_days, label_days, publication_days, last_day, followup_days)
    complete = cohort & (publication_days + followup_days <= last_day)
    measurements = {'eligible_cves': int(np.count_nonzero(complete))}
    measurements.update(summarize_outcomes(outcomes, complete))
    return measurements
