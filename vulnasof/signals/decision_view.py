"""The dated defender-facing values for published CVEs only."""
from dataclasses import dataclass

import numpy as np

from vulnasof.signals.exploit_code import CODE_SOURCES


@dataclass(frozen=True)
class DecisionView:
    day: int
    columns: np.ndarray
    identifiers: np.ndarray
    published: np.ndarray
    lexical: np.ndarray
    cvss: np.ndarray
    epss: np.ndarray
    lev: np.ndarray
    ssvc: np.ndarray
    kev: np.ndarray
    model_version: str
    exploit_code_day: np.ndarray | None = None
    exploit_or_evidence_day: np.ndarray | None = None
    _exploit_code_mask: np.ndarray | None = None

    @property
    def exploit_code_source(self):
        """Tied source names per visible CVE, or None for a release without the signal."""
        if self._exploit_code_mask is None:
            return None
        return np.take(np.array(CODE_SOURCES, dtype=object), self._exploit_code_mask)

    @property
    def exploitation(self):
        """SSVC exploitation values, with an empty string for an absent component."""
        return np.take(np.array(['', 'none', 'poc', 'active']), self.ssvc // 9)

    @property
    def automatable(self):
        """SSVC automatable values, with an empty string for an absent component."""
        return np.take(np.array(['', 'no', 'yes']), self.ssvc // 3 % 3)

    @property
    def technical_impact(self):
        """SSVC technical-impact values, with an empty string for an absent component."""
        return np.take(np.array(['', 'partial', 'total']), self.ssvc % 3)
