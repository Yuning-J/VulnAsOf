"""Microsoft CVRF cohort construction, without silently trimming revised documents."""
from datetime import date
import re


def microsoft_cohort(documents):
    """Union every CVE; use the first monthly Patch Tuesday for repeats.

    Documents can contain older CVEs and post-release additions. Keep those and
    expose the initial revision day so that the mismatch can be audited.
    """
    cohort = {}
    for month, document in sorted(documents.items()):
        month_start = date.fromisoformat(month + '-01')
        first_tuesday = 1 + (1 - month_start.weekday()) % 7
        patch_day = date(month_start.year, month_start.month, first_tuesday + 7).toordinal()
        for vulnerability in document['Vulnerability']:
            identifier = vulnerability['CVE']
            if not re.fullmatch(r'CVE-\d{4}-\d{4,}', identifier):
                continue
            revisions = []
            for revision in vulnerability.get('RevisionHistory', []):
                if revision.get('Date', '')[:4] not in ('', '0001'):
                    revisions.append(date.fromisoformat(revision['Date'][:10]).toordinal())
            initial = min(revisions) if revisions else None
            scores = []
            for score_set in vulnerability.get('CVSSScoreSets', []):
                if score_set.get('BaseScore') is not None:
                    scores.append(float(score_set['BaseScore']))
            if identifier not in cohort:
                cohort[identifier] = {'cve': identifier, 'patch_day': patch_day, 'months': [],
                                      'initial_revision': initial, 'msrc_document_score': max(scores) if scores else None}
            cohort[identifier]['months'].append(month)
            if initial is not None:
                previous = cohort[identifier]['initial_revision']
                cohort[identifier]['initial_revision'] = min(initial, previous) if previous else initial
    return sorted(cohort.values(), key=lambda row: row['cve'])
