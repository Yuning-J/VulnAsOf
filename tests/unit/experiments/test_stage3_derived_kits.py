from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from experiments.extraction.run_extraction import iter_jsonl
from experiments.stage3_derived_kits import derived_row, write_derived_kit
from vulnasof.matching.llm_selection import cpe_name, model_input
from vulnasof.matching.recovery_types import RecoveryFacts
from vulnasof.signals.files import sha256_file, write_json


class DerivedKitTests(unittest.TestCase):
    def test_both_caps_preserve_local_id_and_redact_all_model_facing_fields(self):
        cve = 'CVE-2023-1234'
        facts = RecoveryFacts(frozenset(), (('Acme', cve),), f'Entry {cve}')
        original = {'cve_id': cve, 'model_input': model_input(facts, ()), 'source_unknown': False}
        triples = []
        representatives = {}
        for number in range(55):
            triple = ('a', 'acme', f'{number:02}_{cve}')
            triples.append(triple)
            representatives[triple] = (1, cpe_name(triple))

        for limit in (20, 50):
            with self.subTest(limit=limit), TemporaryDirectory() as path:
                directory = Path(path)
                first = directory / 'first'
                first.mkdir()
                (first / 'prompt.txt').write_text('same prompt\n')
                (first / 'run_extraction.py').write_text('same runner\n')
                files = {'inputs.jsonl.gz': {'sha256': 'first inputs digest'}}
                for name in ('prompt.txt', 'run_extraction.py'):
                    files[name] = {'sha256': sha256_file(first / name)}
                write_json(first / 'manifest.json', {
                    'schema': 1, 'first_day': '2023-01-01', 'last_day': '2026-10-26',
                    'model_release_day': '2026-08-14', 'files': files, 'identifier_policy': 'redacted',
                    'title_policy': 'generated', 'cpe_name_policy': 'dated',
                })
                destination = directory / 'derived'

                row = derived_row(original, [triples[0], *triples], representatives, 1, limit)
                manifest = write_derived_kit(destination, [row], 'fixture\n', limit, {}, first)
                saved, = iter_jsonl(destination / 'inputs.jsonl.gz')

                self.assertEqual(saved['cve_id'], cve)
                self.assertNotIn(cve, str(saved['model_input']))
                self.assertEqual(saved['model_input']['description'], 'Entry [identifier removed]')
                self.assertEqual(len(saved['model_input']['candidates']), limit)
                self.assertEqual(saved['model_input']['candidates'][-1]['id'], limit)
                self.assertEqual((destination / 'prompt.txt').read_bytes(), (first / 'prompt.txt').read_bytes())
                self.assertEqual(manifest['files']['inputs.jsonl.gz']['sha256'],
                                 sha256_file(destination / 'inputs.jsonl.gz'))

    def test_future_dictionary_representative_is_rejected_before_kit_write(self):
        triple = ('a', 'acme', 'widget')
        originals = {'model_input': {}}

        with self.assertRaisesRegex(ValueError, 'Future dictionary representative'):
            derived_row(originals, [triple], {triple: (2, cpe_name(triple))}, 1, 20)
