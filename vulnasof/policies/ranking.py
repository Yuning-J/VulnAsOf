"""Stable priorities built solely from a dated decision view."""
import numpy as np


def publication_priority(view, oldest=False):
    dates = -view.published if oldest else view.published
    dates = dates - np.min(dates)
    lexical_span = int(np.max(view.lexical)) + 1
    return dates.astype(np.int64) * lexical_span + lexical_span - view.lexical


def score_priority(scores, ties, discrete=False):
    if discrete:
        ranks = scores.astype(np.int64) + 1
    else:
        _, ranks = np.unique(scores, return_inverse=True)
    return ranks * (int(np.max(ties)) + 1) + ties


def top_columns(priorities, backlog, capacity):
    if capacity >= len(backlog):
        return backlog
    if capacity <= 0:
        return backlog[:0]
    positions = np.argpartition(priorities[backlog], -capacity)[-capacity:]
    return backlog[positions]


def decision_priorities(view, age_days, severity):
    """Build all deterministic candidate priorities; higher values rank first.

    SSVC points ties use publication day and identifier. Within the first tier,
    higher CVSS-any scores precede lower scores, then the ordinary tie rules apply.
    """
    ties = publication_priority(view)
    priorities = {'FIFO': publication_priority(view, oldest=True), 'Newest-first': ties}
    priorities['EPSS'] = score_priority(view.epss, ties)
    priorities['LEV'] = score_priority(view.lev, ties)
    priorities['SSVC'] = score_priority(view.ssvc, ties, discrete=True)
    epss_span = int(np.max(priorities['EPSS'])) + 1
    priorities['SSVC-then-EPSS'] = view.ssvc.astype(np.int64) * epss_span + priorities['EPSS']
    for name, classification in (('NIST', 0), ('CNA', 1), ('CISA-ADP', 2), ('any', 3)):
        priorities['CVSS-' + name] = score_priority(view.cvss[:, classification], ties, discrete=True)
    critical = (view.day - view.published <= age_days) & (view.cvss[:, 3] >= round(severity * 10))
    priorities['Two-tier'] = np.where(critical, priorities['CVSS-any'] + int(np.max(priorities['EPSS'])) + 1, priorities['EPSS'])
    for name in ('EPSS', 'CVSS-any', 'Two-tier'):
        native = priorities[name]
        priorities['KEV-first-' + name] = native + view.kev * (int(np.max(native)) + 1)
    return priorities


def random_columns(backlog, capacity, generator):
    """Uniformly select from the published, unremediated backlog."""
    return generator.choice(backlog, min(capacity, len(backlog)), replace=False)
