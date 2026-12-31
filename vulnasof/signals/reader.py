"""Verified release reader; labels and snapshot scores are not in decision views."""
import json

import numpy as np

from vulnasof.signals.decision_view import DecisionView
from vulnasof.signals.exploit_code import CODE_SOURCES, EXPLOIT_CODE_FILE, ExploitCodeSignal
from vulnasof.signals.files import verify_release


class SignalReader:
    """Read a verified signal release and serve views at UTC day close."""

    def __init__(self, directory, expected_digest=None):
        self.manifest, self.digest = verify_release(directory, expected_digest)
        self.directory = directory
        self.catalog = {}
        with np.load(directory / 'catalog.npz', allow_pickle=False) as archive:
            for field in archive.files:
                self.catalog[field] = archive[field]
        self.changes = {}
        with np.load(directory / 'cvss.npz', allow_pickle=False) as archive:
            for field in archive.files:
                self.changes[field] = archive[field]
        self.epss = np.load(directory / 'epss.npy', mmap_mode='r', allow_pickle=False)
        self.lev = np.load(directory / 'lev.npy', mmap_mode='r', allow_pickle=False)
        self.assessments = np.load(directory / 'ssvc.npy', allow_pickle=False)
        self.listings = np.load(directory / 'kev.npy', allow_pickle=False)
        self.rejections = np.load(directory / 'rejections.npy', allow_pickle=False) if self.manifest['schema_version'] >= 3 else np.zeros(len(self.listings), dtype=np.int32)
        self.rejection_pauses = []
        if self.manifest['schema_version'] >= 3:
            for identifier, retired_day, resumed_day in self.manifest['snapshot'].get('rejection_pauses', []):
                column = int(np.searchsorted(self.catalog['identifiers'], identifier))
                if column >= len(self.listings) or self.catalog['identifiers'][column] != identifier:
                    raise ValueError('Status interval names a CVE outside the catalogue')
                self.rejection_pauses.append((column, retired_day, resumed_day))
        self.epss_metadata = json.loads((directory / 'epss_metadata.json').read_text())
        self._exploit_code = None
        if self.manifest['schema_version'] == 8:
            with np.load(directory / EXPLOIT_CODE_FILE, allow_pickle=False) as archive:
                self._exploit_code = (archive['exploit_code_day'], archive['exploit_code_source'],
                                      archive['exploit_or_evidence_day'])
        self.reset()

    def reset(self):
        self.previous_day = self.manifest['first_day'] - 1
        self.cvss_position = 0
        self.assessment_position = 0
        self.cvss_scores = np.full((len(self.listings), 4), -1, dtype=np.int16)
        self.ssvc_points = np.zeros(len(self.listings), dtype=np.int16)

    def view(self, day):
        """Return a dated snapshot; calls may repeat or move backwards."""
        self._check_day(day)
        if day < self.previous_day:
            self.reset()
        end = int(np.searchsorted(self.changes['days'], day, side='right'))
        # Assignment in order preserves the last value for repeated (CVE, day) points.
        for position in range(self.cvss_position, end):
            self.cvss_scores[self.changes['columns'][position]] = self.changes['scores'][position]
        self.cvss_position = end
        while self.assessment_position < len(self.assessments) and self.assessments[self.assessment_position, 1] <= day:
            column, assessed_day, points = self.assessments[self.assessment_position]
            self.ssvc_points[column] = points
            self.assessment_position += 1
        self.previous_day = day
        available = (self.catalog['published'] <= day) & ((self.rejections == 0) | (day < self.rejections))
        for column, retired_day, resumed_day in self.rejection_pauses:
            if retired_day <= day < resumed_day:
                available[column] = False
        visible = np.flatnonzero(available)
        row = day - self.manifest['first_day']
        membership = (self.listings[visible] > 0) & (self.listings[visible] <= day)
        visible_code = visible_sources = visible_union = None
        if self._exploit_code is not None:
            code, sources, union = self._exploit_code
            code_days = code[visible]
            union_days = union[visible]
            visible_code = np.where(code_days <= day, code_days, 0)
            visible_sources = np.where(code_days <= day, sources[visible], 0)
            visible_union = np.where(union_days <= day, union_days, 0)
        return DecisionView(day, visible, self.catalog['identifiers'][visible], self.catalog['published'][visible],
                            self.catalog['lexical'][visible], self.cvss_scores[visible].copy(), self.epss[row, visible],
                            self.lev[row, visible], self.ssvc_points[visible].copy(), membership,
                            self.epss_metadata[row]['model_version'], exploit_code_day=visible_code,
                            exploit_or_evidence_day=visible_union, _exploit_code_mask=visible_sources)

    def exploit_code(self, cve: str, *, day: int | None = None) -> ExploitCodeSignal:
        """Return code and union signals for a catalogue ID at day close (default: release cutoff).

        Dates are UTC ordinals. Future or unavailable observations return zero and
        an empty source tuple. Unknown IDs raise KeyError. An unsupported schema
        or a day outside the release window raises ValueError.
        """
        if self._exploit_code is None:
            raise ValueError('Exploit-code signals require release schema 8')
        if day is None:
            day = self.manifest['last_day']
        self._check_day(day)
        identifiers = self.catalog['identifiers']
        column = int(np.searchsorted(identifiers, cve))
        if column == len(identifiers) or identifiers[column] != cve:
            raise KeyError(cve)
        if not self._visible(column, day):
            return ExploitCodeSignal(0, (), 0)
        code, sources, union = self._exploit_code
        code_day = int(code[column]) if code[column] <= day else 0
        union_day = int(union[column]) if union[column] <= day else 0
        return ExploitCodeSignal(code_day, CODE_SOURCES[sources[column]] if code_day else (), union_day)

    def vector_facts(self, day):
        """Return latest visible normalized CVSS vectors, keyed by catalogue column."""
        self._check_day(day)
        publication_days = self.catalog['published']
        facts = {}
        with (self.directory / 'cvss_vectors.jsonl').open() as vector_file:
            for line in vector_file:
                column, effective_day, vectors = json.loads(line)
                if effective_day <= day and self._visible(column, day):
                    facts[column] = (effective_day, vectors)
        return facts

    def ssvc_facts(self, day):
        """Return latest visible SSVC assessment days and component values."""
        self._check_day(day)
        facts = {}
        with (self.directory / 'ssvc_facts.jsonl').open() as assessment_file:
            for line in assessment_file:
                column, assessed_day, points = json.loads(line)
                if assessed_day <= day and self._visible(column, day):
                    previous = facts.get(column)
                    if previous is None or assessed_day >= previous[0]:
                        facts[column] = (assessed_day, points)
        return facts

    def _check_day(self, day):
        if not self.manifest['first_day'] <= day <= self.manifest['last_day']:
            raise ValueError('Decision day outside release window')

    def description_facts(self, day):
        """Return visible columns mapped to (effective day, English text or None)."""
        return self._text_facts('descriptions.jsonl', day)

    def cwe_facts(self, day):
        """Return visible columns mapped to (effective day, CWE IDs or None)."""
        return self._text_facts('cwes.jsonl', day)

    def _text_facts(self, filename, day):
        self._check_day(day)
        if self.manifest['schema_version'] < 2:
            raise ValueError('Text facts require release schema 2')
        facts = {}
        with (self.directory / filename).open() as facts_file:
            for line in facts_file:
                column, effective_day, value = json.loads(line)
                if effective_day <= day and self._visible(column, day):
                    facts[column] = (effective_day, value)
        return facts

    def configuration_facts(self, day):
        """Return visible columns mapped to (day, configuration roots or None)."""
        if self.manifest['schema_version'] < 4:
            raise ValueError('Product facts require release schema 4')
        return self._text_facts('configurations.jsonl', day)

    def affected_product_facts(self, day):
        """Return visible columns mapped to (day, CNA/ADP entries or None)."""
        if self.manifest['schema_version'] < 4:
            raise ValueError('Product facts require release schema 4')
        return self._text_facts('affected_products.jsonl', day)

    def publication_descriptions(self):
        """Return every catalogue CVE's English text at its publication-day close.

        Values are in catalogue order, including CVEs published before the
        release window. None denotes conservative uncertainty; '' is absence.
        """
        if self.manifest['schema_version'] < 2:
            raise ValueError('Text facts require release schema 2')
        descriptions = [None] * len(self.catalog['identifiers'])
        with (self.directory / 'descriptions.jsonl').open() as descriptions_file:
            for line in descriptions_file:
                column, effective_day, text = json.loads(line)
                if effective_day <= self.catalog['published'][column]:
                    descriptions[column] = text
        return descriptions

    def _visible(self, column, day):
        if self.catalog['published'][column] > day or (self.rejections[column] > 0 and day >= self.rejections[column]):
            return False
        for retired_column, retired_day, resumed_day in self.rejection_pauses:
            if retired_column == column and retired_day <= day < resumed_day:
                return False
        return True
