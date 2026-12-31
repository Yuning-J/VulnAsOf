import csv
import json
from pathlib import Path
import tempfile
import unittest

from vulnasof.engine.replay import simulate
from vulnasof.engine.run import configure_runs
from vulnasof.engine.storage import save_runs
from vulnasof.evaluation.tables import write_outcome_tables
from vulnasof.labels.store import read_labels
from vulnasof.signals.reader import SignalReader
from support.builders import raw_release


class TableTests(unittest.TestCase):
    def test_full_policy_tables_preserve_hand_calculated_outcomes_and_bootstrap_counts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            release, digest = raw_release(root, second_listing_date='2024-01-03')
            reader = SignalReader(release, digest)
            first_day = reader.manifest['first_day']
            runs = configure_runs(4, [1.0], 7, 2)
            simulate(reader, runs, read_labels(release), 3, 9.0)
            run_directory = root / 'runs'
            save_runs(run_directory, runs, digest, 3, 9.0)

            write_outcome_tables(reader, run_directory, root / 'tables', first_day, first_day + 3, 100, 7, 60)

            with (root / 'tables' / 'outcomes.csv').open() as table_file:
                rows = list(csv.DictReader(table_file))
            epss = next(row for row in rows if row['policy'] == 'EPSS' and row['cohort'] == 'pooled' and row['label_set'] == 'kev')
            random = next(row for row in rows if row['policy'] == 'Random' and row['cohort'] == 'pooled' and row['label_set'] == 'kev')
            with (root / 'tables' / 'paired_contrasts.csv').open() as table_file:
                contrasts = list(csv.DictReader(table_file))
            self.assertEqual(float(epss['coverage']), 0.0)
            self.assertEqual(float(epss['mean_exposure']), 1.0)
            self.assertEqual(int(random['seed_count']), 2)
            self.assertEqual(len(contrasts), 18)
            self.assertTrue((root / 'tables' / 'fixed_followup.csv').is_file())
            self.assertEqual(json.loads((root / 'tables' / 'statistics.json').read_text())['draws'], 100)
