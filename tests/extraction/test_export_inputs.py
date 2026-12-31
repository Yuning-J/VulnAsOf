import json
from pathlib import Path
import tempfile
import unittest

from experiments.extraction.export_inputs import export_inputs
from vulnasof.signals.reader import SignalReader
from support.text_builders import text_release

FIRST_DAY = 738886
SECOND_DAY = 738887


class ExportInputsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        release, digest = text_release(self.root)
        self.reader = SignalReader(release, digest)
        self.output = self.root / 'extraction'

    def written_records(self):
        records = []
        for line in (self.output / 'inputs.jsonl').read_text().splitlines():
            records.append(json.loads(line))
        return records

    def test_each_cve_in_the_range_is_written_with_its_publication_day_description(self):
        export_inputs(self.reader, self.output, FIRST_DAY, SECOND_DAY, sample_size=0, seed=0)

        self.assertEqual(self.written_records(), [
            {'cve_id': 'CVE-2024-0001', 'description': 'alpha'},
            {'cve_id': 'CVE-2024-0002', 'description': 'first'},
            {'cve_id': 'CVE-2024-0003', 'description': 'snapshot'},
        ])

    def test_cve_with_an_unknown_publication_day_description_is_counted_and_left_out(self):
        export_inputs(self.reader, self.output, FIRST_DAY, SECOND_DAY, sample_size=0, seed=0)

        manifest = json.loads((self.output / 'inputs_manifest.json').read_text())
        self.assertEqual(manifest['unknown_on_publication_day'], 1)
        self.assertEqual(manifest['written'], 3)
        self.assertEqual(manifest['release_sha256'], self.reader.digest)

    def test_cve_published_after_the_range_is_not_written(self):
        export_inputs(self.reader, self.output, FIRST_DAY, FIRST_DAY, sample_size=0, seed=0)

        written_ids = []
        for record in self.written_records():
            written_ids.append(record['cve_id'])
        self.assertEqual(written_ids, ['CVE-2024-0001', 'CVE-2024-0002'])

    def test_sample_of_two_with_a_fixed_seed_writes_the_same_two_cves_each_time(self):
        export_inputs(self.reader, self.output, FIRST_DAY, SECOND_DAY, sample_size=2, seed=7)
        first_sample = self.written_records()

        export_inputs(self.reader, self.output, FIRST_DAY, SECOND_DAY, sample_size=2, seed=7)

        self.assertEqual(self.written_records(), first_sample)
        self.assertEqual(len(first_sample), 2)

    def test_sample_larger_than_the_eligible_cves_is_refused(self):
        with self.assertRaises(ValueError):
            export_inputs(self.reader, self.output, FIRST_DAY, SECOND_DAY, sample_size=4, seed=0)


if __name__ == '__main__':
    unittest.main()
