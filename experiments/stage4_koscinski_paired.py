"""Separate missing EPSS scores from low ones in the single-day Koscinski comparison.

`experiments.stage4_koscinski` reads, for each KEV CVE, the EPSS score of one day: the day before
its KEV listing (`daily_pre_kev`) or the day before its first public report of exploitation
(`daily_pre_evidence`). The share above 0.5 falls between the two, partly because many CVEs have
no score on the earlier day. This check restricts both to the CVEs scored on both days.
"""
import argparse
import csv
from pathlib import Path

from vulnasof.signals.files import write_json

# The published cohort is 1,226 KEV CVEs; the first 1,226 listings end on this day.
COHORT_END = '2024-12-03'
COHORT_SIZE = 1226
THRESHOLD = 0.5


def read_single_day_scores(handle):
    """Map variant to CVE to (label day, score or None, label day outside the EPSS archive)."""
    scores = {'daily_pre_kev': {}, 'daily_pre_evidence': {}}
    for row in csv.DictReader(handle):
        if row['variant'] not in scores:
            continue
        score = float(row['max_or_last_epss'])
        scores[row['variant']][row['cve']] = (row['label_day'], score if score >= 0 else None,
                                              row['outside_archive'] == 'True')
    return scores


def summarise(scores, cohort_end, cohort_size):
    """Count scores above THRESHOLD on each day, overall and among CVEs scored on both days.

    The cohort is the KEV CVEs listed by `cohort_end`, which must number `cohort_size`.
    """
    before_listing, before_evidence = scores['daily_pre_kev'], scores['daily_pre_evidence']
    cohort = []
    for cve, (listing_day, _score, _outside) in before_listing.items():
        if listing_day <= cohort_end:
            cohort.append(cve)
    if len(cohort) != cohort_size:
        raise ValueError(f'Expected {cohort_size} KEV CVEs listed by {cohort_end}, found {len(cohort)}')
    scored_both = []
    evidence_unscored_outside_archive = 0
    evidence_unscored_in_archive = 0
    for cve in cohort:
        _day, evidence_score, outside_archive = before_evidence[cve]
        if evidence_score is None:
            if outside_archive:
                evidence_unscored_outside_archive += 1
            else:
                evidence_unscored_in_archive += 1
        elif before_listing[cve][1] is not None:
            scored_both.append(cve)
    in_archive = []
    for cve in cohort:
        if not before_evidence[cve][2]:
            in_archive.append(cve)
    return {
        'in_archive_n': len(in_archive),
        'in_archive_above_before_listing': sum(_above(before_listing[cve][1]) for cve in in_archive),
        'in_archive_above_before_evidence': sum(_above(before_evidence[cve][1]) for cve in in_archive),
        'cohort_n': len(cohort),
        'threshold': THRESHOLD,
        'above_before_listing': sum(_above(before_listing[cve][1]) for cve in cohort),
        'above_before_evidence': sum(_above(before_evidence[cve][1]) for cve in cohort),
        'unscored_before_listing': sum(before_listing[cve][1] is None for cve in cohort),
        'unscored_before_evidence_outside_archive': evidence_unscored_outside_archive,
        'unscored_before_evidence_in_archive': evidence_unscored_in_archive,
        'scored_both_n': len(scored_both),
        'scored_both_above_before_listing': sum(_above(before_listing[cve][1]) for cve in scored_both),
        'scored_both_above_before_evidence': sum(_above(before_evidence[cve][1]) for cve in scored_both),
    }


def _above(score):
    return score is not None and score > THRESHOLD


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scores', type=Path, default=Path('results/stage4/A_kev_history_cves.csv'))
    parser.add_argument('--destination', type=Path, default=Path('results/stage4_koscinski_paired'))
    arguments = parser.parse_args()
    arguments.destination.mkdir(parents=True, exist_ok=False)
    with arguments.scores.open(newline='') as handle:
        summary = summarise(read_single_day_scores(handle), COHORT_END, COHORT_SIZE)
    write_json(arguments.destination / 'summary.json', summary)
    print(summary)


if __name__ == '__main__':
    main()
