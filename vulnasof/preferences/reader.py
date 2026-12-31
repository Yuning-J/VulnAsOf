"""Verified feature lookup and strict consumer-facing annual-fit validation."""
from bisect import bisect_right
from datetime import date
import gzip
import json
import math
import re

from vulnasof.signals.files import sha256_file


class DatedFeatureReader:
    """Load CVEs lazily; query latest change on/before an in-window day.

    directory contains dated_features.jsonl.gz and manifest.json. Identifiers
    optionally restricts lookups to a ticket set. Missing CVEs and
    pre-publication queries return None; out-of-window days raise ValueError.
    Digests are checked at construction; row shape/order are checked on lookup.
    """

    def __init__(self, directory, identifiers=None, expected_manifest_digest=None):
        if expected_manifest_digest is not None and sha256_file(directory / 'manifest.json') != expected_manifest_digest:
            raise ValueError('Feature manifest digest mismatch')
        self.manifest = json.loads((directory / 'manifest.json').read_text())
        if self.manifest['schema'] != 1:
            raise ValueError('Unsupported feature schema')
        for name, digest in self.manifest['files'].items():
            if sha256_file(directory / name) != digest:
                raise ValueError('Dated feature digest mismatch: ' + name)
        self.path = directory / 'dated_features.jsonl.gz'
        self.first_day = date.fromisoformat(self.manifest['first_day']).toordinal()
        self.last_day = date.fromisoformat(self.manifest['last_day']).toordinal()
        with gzip.open(directory / 'index.json.gz', 'rt') as handle:
            self.index = json.load(handle)
        if (len(self.index) != self.manifest['cves']
                or sum(entry[2] for entry in self.index.values()) != self.manifest['change_points']):
            raise ValueError('Feature index count mismatch')
        self.histories = {}
        self.selected = None if identifiers is None else set(identifiers)

    def load_cve(self, cve):
        """Decode and validate one indexed gzip member on first use."""
        if cve not in self.index or (self.selected is not None and cve not in self.selected):
            return [], []
        offset, length, row_count = self.index[cve]
        if offset < 0 or length <= 0 or offset + length > self.path.stat().st_size:
            raise ValueError('Invalid feature index offset')
        with self.path.open('rb') as archive:
            archive.seek(offset)
            content = gzip.decompress(archive.read(length)).decode()
        days, vectors = [], []
        for line in content.splitlines():
            identifier, iso_day, vector = json.loads(line)
            day = date.fromisoformat(iso_day).toordinal()
            if identifier != cve or (days and day <= days[-1]):
                raise ValueError('Unordered or duplicate feature change point')
            if not self.first_day <= day <= self.last_day or len(vector) != len(self.manifest['features']):
                raise ValueError('Invalid feature day or vector length')
            if any(value is not None and (type(value) not in (int, float) or not math.isfinite(value)) for value in vector):
                raise ValueError('Non-numeric feature')
            days.append(day)
            vectors.append(vector)
        if len(days) != row_count:
            raise ValueError('Feature row count mismatch')
        self.histories[cve] = days, vectors
        return days, vectors

    def vector(self, cve, day):
        """Return a copy of the latest raw vector, or None before first visibility.

        day accepts ISO YYYY-MM-DD, datetime.date, or a UTC ordinal integer.
        """
        if isinstance(day, str):
            day = date.fromisoformat(day).toordinal()
        elif isinstance(day, date):
            day = day.toordinal()
        if not self.first_day <= day <= self.last_day:
            raise ValueError('Feature query outside release window')
        if cve not in self.histories:
            self.load_cve(cve)
        days, vectors = self.histories.get(cve, ([], []))
        position = bisect_right(days, day) - 1
        return None if position < 0 else list(vectors[position])


def read_feature_vector(reader, cve, day):
    """Importable single-query function using a reusable DatedFeatureReader."""
    return reader.vector(cve, day)


def read_annual_preferences(path):
    """Read schema 1; refuse an unpinned artifact before consumer use.

    A null prior is legitimate when the dated release has no eligible sample.
    Current outcomes may cross calendar years; their actual dates are retained.
    """
    document = json.loads(path.read_text())
    if document.get('schema') != 1 or document.get('provider') != 'Yuning-J/VulnAsOf':
        raise ValueError('Expected VulnAsOf annual preferences schema 1')
    if not re.fullmatch('[0-9a-f]{40}', document.get('source_commit', '')):
        raise ValueError('source_commit must be filled with the artifact commit before consumer use')
    names = document['features']
    if not names or len(set(names)) != len(names):
        raise ValueError('Invalid feature order')
    years = set()
    for entry in document['years']:
        year = entry['year']
        if year in years:
            raise ValueError('Duplicate year')
        years.add(year)
        for role in ('current', 'prior'):
            fit = entry[role]
            if fit is None:
                if role != 'prior' or not entry.get('prior_reason'):
                    raise ValueError('Missing fit without a prior-sample reason')
                continue
            for key in ('coefficients', 'fill', 'center', 'scale'):
                if len(fit[key]) != len(names) or any(not math.isfinite(value) for value in fit[key]):
                    raise ValueError('Invalid model transform')
            if not math.isfinite(fit['intercept']) or any(value <= 0 for value in fit['scale']):
                raise ValueError('Invalid intercept or scale')
            first = date.fromisoformat(fit['first_publication'])
            last = date.fromisoformat(fit['last_publication'])
            observed = date.fromisoformat(fit['last_outcome_observed'])
            followup = date.fromisoformat(fit['last_followup'])
            if not first <= last <= followup or observed > followup or observed < last:
                raise ValueError('Invalid training dates')
            if role == 'current' and (first.year != year or last.year != year):
                raise ValueError('Current publications outside evaluation year')
            if role == 'prior' and (last.year >= year or max(observed, followup) > date(year, 1, 1)):
                raise ValueError('Prior contains future follow-up')
            if fit['output_transform'] != 'logistic_probability':
                raise ValueError('Unsupported output transform')
    return document
