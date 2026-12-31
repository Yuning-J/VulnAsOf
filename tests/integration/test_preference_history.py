"""Raw-release projection, no-lookahead and indexed reader integration."""
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import numpy as np

from vulnasof.matching.cna_normalised import CnaNormalised
from vulnasof.matching.either import Either
from vulnasof.matching.nvd_cpe import NvdCpe
from vulnasof.preferences.features import cwe_features, cvss_features, feature_names
from vulnasof.preferences.history import FeatureHistory, export_features, history_vectors, read_histories, vendor_counts
from vulnasof.preferences.reader import DatedFeatureReader, read_feature_vector
from vulnasof.signals.files import sha256_file, write_json
from support.builders import sample_vector
from support.preference_builders import preference_release


def projected_release(root, truncate_at=None):
    catalog, dictionary = preference_release(root, truncate_at)
    matcher = Either(NvdCpe(), CnaNormalised(dictionary, .85))
    histories = read_histories(root, catalog, np.zeros(2), {}, matcher, dictionary, frozenset(), 100, 110)
    counts = vendor_counts(histories, 100, 110)
    return histories, counts


class PreferenceHistoryTests(unittest.TestCase):
    def test_missing_metric_on_t_becomes_visible_on_t_plus_one(self):
        with TemporaryDirectory() as directory:
            histories, counts = projected_release(Path(directory))
            points = list(history_vectors(histories[0], counts, 100, 110))

        self.assertEqual(points[0][1][:2], [None, 1])
        self.assertEqual(points[1][0], 101)
        self.assertEqual(points[1][1][:2], [1, 0])

    def test_removing_all_future_release_points_preserves_all_past_features(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            full, full_counts = projected_release(root / 'full')
            truncated, truncated_counts = projected_release(root / 'truncated', 101)
            for original, reduced in zip(full, truncated, strict=True):
                earlier_original = []
                earlier_reduced = []
                for day, vector in history_vectors(original, full_counts, 100, 110):
                    if day <= 101:
                        earlier_original.append((day, vector))
                for day, vector in history_vectors(reduced, truncated_counts, 100, 110):
                    if day <= 101:
                        earlier_reduced.append((day, vector))

                self.assertEqual(earlier_original, earlier_reduced)

    def test_vendor_count_excludes_same_day_publications(self):
        with TemporaryDirectory() as directory:
            histories, counts = projected_release(Path(directory))

        self.assertEqual(counts['vendor'][:4].tolist(), [0, 1, 2, 2])

    def test_vendor_window_includes_365_days_ago_and_expires_at_366(self):
        history = FeatureHistory(0, 'CVE-2024-0001', 100, [(100, (0,) * 22, ('vendor',))])

        counts = vendor_counts([history], 100, 470)

        self.assertEqual(counts['vendor'][365], 1)
        self.assertEqual(counts['vendor'][366], 0)

    def test_rejection_pause_exports_null_then_restores_dated_state(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            catalog, dictionary = preference_release(root)
            matcher = Either(NvdCpe(), CnaNormalised(dictionary, .85))
            histories = read_histories(root, catalog, np.zeros(2), {0: [(102, 104)]}, matcher, dictionary, frozenset(), 100, 110)
            counts = vendor_counts(histories, 100, 110)
            points = dict(history_vectors(histories[0], counts, 100, 110))

        self.assertEqual(points[102], [None] * 23)
        self.assertEqual(points[104][0], 1)
        self.assertEqual(points[104][11], 1)

    def test_dictionary_creation_enables_hardware_only_on_creation_day(self):
        with TemporaryDirectory() as directory:
            histories, counts = projected_release(Path(directory))
            points = dict(history_vectors(histories[0], counts, 100, 110))

        self.assertEqual(points[102][11], 0)
        self.assertEqual(points[104][11], 1)

    def test_indexed_reader_returns_latest_point_and_preserves_nulls(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            histories, counts = projected_release(root)
            vectors, total = export_features(histories, counts, 100, 110, root / 'dated_features.jsonl.gz')
            files = {}
            for name in ('dated_features.jsonl.gz', 'index.json.gz'):
                files[name] = sha256_file(root / name)
            write_json(root / 'manifest.json', {'schema': 1, 'features': feature_names(), 'cves': 2, 'change_points': total,
                       'first_day': date.fromordinal(100).isoformat(), 'last_day': date.fromordinal(110).isoformat(), 'files': files})
            reader = DatedFeatureReader(root)

            self.assertEqual(read_feature_vector(reader, histories[0].cve, 100)[:2], [None, 1])
            self.assertEqual(reader.vector(histories[0].cve, 106), reader.vector(histories[0].cve, 110))
            self.assertEqual(reader.vector(histories[0].cve, 103)[11], 0)
            self.assertEqual(reader.vector(histories[0].cve, 104)[11], 1)
            self.assertIsNone(reader.vector(histories[1].cve, 100))
            self.assertIsNone(reader.vector('unknown', 104))
            with self.assertRaisesRegex(ValueError, 'outside release'):
                reader.vector(histories[0].cve, 111)

    def test_cwe_multi_hot_mapping_and_missing_are_explicit(self):
        self.assertEqual(cwe_features(['CWE-79', 'CWE-416', 'CWE-9999']), [1, 1, 0, 0, 0, 1, 0])
        self.assertEqual(cwe_features(None), [None] * 6 + [1])

    def test_any_scorer_prefers_primary_class_before_fallback_scorers(self):
        lower = 'CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L'

        features = cvss_features([[0, '3.1', lower], [1, '3.1', sample_vector()]])

        self.assertEqual(features[:2], [0, 0])
