import json
from pathlib import Path
import tempfile
import unittest

from vulnasof.signals.files import sha256_file
from support.builders import raw_release
from support.cli import run_cli


class CliTests(unittest.TestCase):
    def test_local_inputs_produce_a_pinned_release_schedules_and_outcome_tables(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            raw_release(root, second_listing_date='2024-01-03')
            release = root / 'cli-release'
            choices = root / 'choice.json'
            choices.write_text(json.dumps({'age_days': 3, 'severity': 9.0}))
            build_arguments = ['--output', release, '--snapshot', root / 'snapshot.jsonl', '--history', root / 'history',
                               '--epss', root / 'epss', '--kev', root / 'kev.csv', '--reports', root / 'reports.db',
                               '--patch-dates', root / 'patches.csv', '--provenance', root / 'provenance.tsv',
                               '--start', '2024-01-01', '--end', '2024-01-04', '--history-start', '2024-01-01',
                               '--evidence-end', '2024-01-04', '--missing-epss-day', '2024-01-02']

            run_cli('experiments.build_release', build_arguments)
            digest = sha256_file(release / 'manifest.json')
            run_cli('experiments.run', ['--release', release, '--release-sha256', digest, '--output', root / 'runs',
                                             '--choice', choices, '--seed', 7, '--random-seeds', 2, '--capacities', 1.0])
            run_cli('experiments.write_tables', ['--release', release, '--release-sha256', digest, '--runs', root / 'runs',
                                                      '--output', root / 'tables', '--holdout-start', '2024-01-01',
                                                      '--development-end', '2024-01-04', '--draws', 100, '--seed', 7])

            configuration = json.loads((root / 'runs' / 'runs.json').read_text())
            self.assertEqual(configuration['release_sha256'], digest)
            self.assertEqual(len(configuration['runs']), 22)
            self.assertTrue((root / 'tables' / 'outcomes.csv').is_file())
            self.assertTrue((root / 'tables' / 'paired_contrasts.csv').is_file())
