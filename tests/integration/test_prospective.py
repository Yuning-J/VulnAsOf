import copy
import csv
from datetime import date
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import numpy as np

from vulnasof.prospective.analysis import run_analysis, verify_cohort_manifest, write_tables
from vulnasof.prospective.freeze import validate_freeze
from vulnasof.signals.reader import SignalReader
from vulnasof.signals.files import write_json
from support.builders import raw_release
from support.cli import run_cli
from support.prospective_builders import freeze_record, prospective_archive


class ProspectiveTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.repository = Path(__file__).resolve().parents[2]
        self.protocol = self.repository / 'docs/protocol.md'

    def test_frozen_parameter_changes_are_rejected(self):
        record = freeze_record(self.repository, self.protocol)
        for field in record['parameters']:
            with self.subTest(parameter=field):
                changed = copy.deepcopy(record)
                changed['parameters'][field] = 'changed'

                with self.assertRaisesRegex(ValueError, 'Frozen parameters'):
                    validate_freeze(changed, self.repository, self.protocol, True)

    def test_changed_commit_sources_versions_policies_contrasts_and_protocol_refuse(self):
        record = freeze_record(self.repository, self.protocol)
        for field in ('code_commit', 'code_sha256', 'versions', 'policies', 'contrasts', 'protocol_sha256'):
            with self.subTest(field=field):
                changed = copy.deepcopy(record)
                changed[field] = 'changed'

                with self.assertRaises(ValueError):
                    validate_freeze(changed, self.repository, self.protocol, True)

    def test_inconsistent_enrolment_day_refuses(self):
        record = freeze_record(self.repository, self.protocol)
        record['first_enrolment_day'] = '2024-01-02'

        with self.assertRaisesRegex(ValueError, 'disagree'):
            validate_freeze(record, self.repository, self.protocol, True)

    def test_analysis_cli_builds_exact_window_evaluates_complete_cohort_and_writes_tables(self):
        record, end = prospective_archive(self.root, self.repository, self.protocol)
        output = self.root / 'analysis'

        run_cli('experiments.run_prospective', ['--freeze-record', self.root / 'freeze.json',
                '--protocol', self.protocol, '--input-directory', self.root, '--feeds', 'feeds',
                '--history', 'nvd_history', '--epss', 'epss_daily', '--kev', 'kev.csv',
                '--provenance', 'provenance.tsv', '--analysis-day', '2024-04-30', '--output', output,
                '--historical-dry-run'])

        reader = SignalReader(output / 'release')
        verify_cohort_manifest(reader, record, date(2021, 4, 14).toordinal(), end)
        self.assertEqual(len(reader.catalog['published']), 1626)
        omitted_column = np.searchsorted(reader.catalog['identifiers'], 'CVE-2024-3049')
        omitted_row = date(2024, 1, 2).toordinal() - reader.manifest['first_day']
        self.assertEqual(reader.epss[omitted_row, omitted_column], np.float32(.9))
        with (output / 'primary/contrasts.csv').open() as contrasts_file:
            contrasts = list(csv.DictReader(contrasts_file))
        self.assertEqual(len(contrasts), 3)
        self.assertEqual(contrasts[2]['metric'], 'coverage')
        with (output / 'primary/descriptive.csv').open() as descriptive_file:
            descriptive = list(csv.DictReader(descriptive_file))
        self.assertEqual(len(descriptive), 26)
        self.assertEqual(descriptive[0]['seed_count'], '20')
        self.assertEqual(float(descriptive[0]['addressable']), 50)
        with np.load(output / 'primary/schedules.npz', allow_pickle=False) as archive:
            self.assertEqual(archive['remediation_days'].shape, (45, 1626))
            self.assertGreater(np.count_nonzero(archive['remediation_days'][:, :160]), 0)
        with np.load(output / 'sensitivity/schedules.npz', allow_pickle=False) as archive:
            self.assertTrue(np.all(archive['remediation_days'][:, :160] == 0))
            self.assertTrue(np.all(archive['offered_capacity'][:1] == 0))
        with (output / 'sensitivity/contrasts.csv').open() as contrasts_file:
            sensitivity = list(csv.DictReader(contrasts_file))
        self.assertEqual(len(sensitivity), 3)
        for contrast in sensitivity:
            self.assertNotEqual(contrast['difference'], '')
            for field in ('lower_95', 'upper_95', 'p_value', 'holm_p_value'):
                self.assertEqual(contrast[field], '')
        summary = json.loads((output / 'summary.json').read_text())
        self.assertEqual(summary['designs']['primary']['release_sha256'],
                         summary['designs']['sensitivity']['release_sha256'])
        self.assertEqual(summary['designs']['primary']['addressable'],
                         summary['designs']['sensitivity']['addressable'])
        measurements = json.loads((output / 'measurements.json').read_text())
        self.assertGreater(measurements['seconds'], 0)
        self.assertGreater(measurements['peak_memory_mib'], 0)
        changed = copy.deepcopy(record)
        changed['parameters']['capacity_fraction'] = 0.2
        with self.assertRaisesRegex(ValueError, 'frozen parameters'):
            verify_cohort_manifest(reader, changed, date(2021, 4, 14).toordinal(), end)

    def test_changed_parameter_cli_refuses_before_creating_output(self):
        record = freeze_record(self.repository, self.protocol)
        record['parameters']['capacity_fraction'] = 0.2
        write_json(self.root / 'freeze.json', record)

        with self.assertRaises(subprocess.CalledProcessError) as failure:
            run_cli('experiments.run_prospective', ['--freeze-record', self.root / 'freeze.json',
                    '--protocol', self.protocol, '--input-directory', self.root, '--feeds', 'missing',
                    '--history', 'missing', '--epss', 'missing', '--kev', 'missing', '--provenance', 'missing',
                    '--analysis-day', '2024-04-30', '--output', self.root / 'refused', '--historical-dry-run'])

        self.assertIn('Frozen parameters', failure.exception.stderr)
        self.assertFalse((self.root / 'refused').exists())

    def test_analysis_date_mismatch_refuses_before_creating_output(self):
        record, end = prospective_archive(self.root, self.repository, self.protocol)
        inputs = {'feeds': self.root / 'feeds', 'kev': self.root / 'kev.csv'}

        with self.assertRaisesRegex(ValueError, 'expected 2024-04-30'):
            run_analysis(record, self.repository, self.protocol, inputs, self.root / 'refused', end - 1, True)

        self.assertFalse((self.root / 'refused').exists())

    def test_no_addressable_labels_writes_undefined_contrasts(self):
        release, digest = raw_release(self.root)
        reader = SignalReader(release, digest)
        record = freeze_record(self.repository, self.protocol)
        names = ['Snapshot-NIST', 'CVSS-NIST', 'Two-tier', 'EPSS', 'CVSS-any']
        schedules = np.zeros((5, 4), dtype=np.int32)

        write_tables(reader, record, self.root, names, [-1] * 5, schedules)

        with (self.root / 'contrasts.csv').open() as contrasts_file:
            contrasts = list(csv.DictReader(contrasts_file))
        self.assertEqual(len(contrasts), 3)
        for contrast in contrasts:
            self.assertEqual(contrast['difference'], '')
            self.assertEqual(contrast['holm_p_value'], '')
