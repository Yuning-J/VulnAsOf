"""Reference rankings that explicitly accept information unavailable to defenders."""
import numpy as np

from vulnasof.policies.ranking import publication_priority, score_priority


def snapshot_priorities(view, snapshot_scores):
    priorities = {}
    ties = publication_priority(view)
    for name, classification in (('NIST', 0), ('CNA', 1), ('any', 3)):
        priorities['Snapshot-' + name] = score_priority(snapshot_scores[view.columns, classification], ties, discrete=True)
    return priorities


def oracle_order(view, backlog, label_days):
    """Rank labelled CVEs by earliest label, then EPSS, then the standard ties."""
    backlog_label_days = label_days[view.columns[backlog]]
    ordering_label_days = np.where(backlog_label_days > 0, backlog_label_days, np.iinfo(np.int32).max)
    order = np.lexsort((view.lexical[backlog], -view.published[backlog], -view.epss[backlog], ordering_label_days))
    return backlog[order]


def oracle_priorities(view, label_days):
    """Encode one total order for reuse across different capacity backlogs."""
    order = oracle_order(view, np.arange(len(view.columns)), label_days)
    priorities = np.empty(len(view.columns), dtype=np.int64)
    priorities[order] = np.arange(len(view.columns), 0, -1, dtype=np.int64)
    return priorities
