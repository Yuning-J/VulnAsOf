import hashlib
import gzip
import json
from pathlib import Path
import tempfile
import unittest

from experiments.chain_llm_kit import (
    inventory_touching,
    load_supplement_records,
    prompt_record_bytes,
    reply_source,
    validate_supplement_coverage,
    write_kit_docs,
    write_supplement_inputs,
)


class ChainKitTests(unittest.TestCase):
    def test_inventory_touch_requires_the_full_triple(self):
        products = {('a', 'vendor', 'product'), ('o', 'other', 'os')}

        self.assertTrue(inventory_touching([('h', 'vendor', 'product'), ('o', 'other', 'os')], products))
        self.assertFalse(inventory_touching([('h', 'vendor', 'product'), ('a', 'other', 'product')], products))
        self.assertFalse(inventory_touching([], products))

    def test_byte_identical_record_reuses_reply(self):
        identifier = 'CVE-2024-1000'
        encoded = prompt_record_bytes({'cve_id': identifier, 'model_input': {'description': 'Affected café'}})
        digest = hashlib.sha256(encoded).hexdigest()

        self.assertEqual(reply_source(identifier, encoded, {identifier: digest}, {identifier}, 'archive.jsonl'),
                         ('archive.jsonl', digest))

    def test_changed_record_requires_a_new_reply(self):
        identifier = 'CVE-2024-1000'
        archived = b'{"cve_id": "CVE-2024-1000", "model_input": {"description": "Old description"}}'
        changed = prompt_record_bytes({'cve_id': identifier, 'model_input': {'description': 'New description'}})
        digests = {identifier: hashlib.sha256(archived).hexdigest()}

        self.assertIsNone(reply_source(identifier, changed, digests, {identifier}, 'archive.jsonl'))

    def test_identical_record_without_reply_requires_a_new_reply(self):
        identifier = 'CVE-2024-1000'
        encoded = prompt_record_bytes({'cve_id': identifier, 'model_input': {'description': 'Affected product'}})
        digests = {identifier: hashlib.sha256(encoded).hexdigest()}

        self.assertIsNone(reply_source(identifier, encoded, digests, set(), 'archive.jsonl'))

    def test_supplement_contains_exact_reused_records_and_covers_v1_kit(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            archive_path = root / 'archive.jsonl.gz'
            reuse_path = root / 'reuse.csv'
            output_path = root / 'inputs.jsonl.gz'
            archive_lines = []
            reuse_rows = []
            identifiers = ('CVE-2024-1000', 'CVE-2024-1001', 'CVE-2024-1002')
            for identifier in identifiers:
                record = {'cve_id': identifier, 'model_input': {'description': identifier}}
                line = (json.dumps(record, ensure_ascii=False) + '\n').encode('utf-8')
                archive_lines.append(line)
                if identifier != 'CVE-2024-1002':
                    digest = hashlib.sha256(line.removesuffix(b'\n')).hexdigest()
                    reuse_rows.append((identifier, 'stage3.jsonl', digest))
            with archive_path.open('wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as handle:
                for line in archive_lines:
                    handle.write(line)
            with reuse_path.open('w') as handle:
                handle.write('cve,reply_source,input_sha256\n')
                for identifier, source, digest in reuse_rows:
                    handle.write(f'{identifier},{source},{digest}\n')

            records, digests = load_supplement_records(reuse_path, archive_path)
            write_supplement_inputs(output_path, records)
            actual_lines = []
            with gzip.open(output_path, 'rb') as handle:
                for line in handle:
                    actual_lines.append(line)
            expected_lines = []
            for line in archive_lines:
                identifier = json.loads(line)['cve_id']
                if identifier in digests:
                    expected_lines.append(line)

            self.assertEqual(actual_lines, expected_lines)
            v1_summary = {'counts': {'new': 1, 'reused': 2, 'inventory_touching': 3}}
            coverage = validate_supplement_coverage(set(digests), set(digests), {'CVE-2024-1002'}, v1_summary)
            self.assertEqual(coverage['combined_records'], 3)
            self.assertTrue(coverage['disjoint'])
            self.assertTrue(coverage['covers_all_inventory_touching'])

    def test_supplement_rejects_record_with_wrong_reuse_digest(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            archive_path = root / 'archive.jsonl.gz'
            reuse_path = root / 'reuse.csv'
            record = {'cve_id': 'CVE-2024-1000', 'model_input': {'description': 'Changed'}}
            line = (json.dumps(record) + '\n').encode('utf-8')
            with archive_path.open('wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as handle:
                handle.write(line)
            with reuse_path.open('w') as handle:
                handle.write('cve,reply_source,input_sha256\n')
                handle.write(
                    'CVE-2024-1000,stage3.jsonl,'
                    f'{hashlib.sha256(b"original record").hexdigest()}\n'
                )

            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                load_supplement_records(reuse_path, archive_path)

    def test_generated_run_notes_use_supplied_branch_and_protocol(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            kit = Path(temporary_directory)
            write_kit_docs(
                kit, {'records': 3}, 'Qwen4-35B-A3B-FP8', 'http://localhost:8020/v1',
                'chain-llm-results-supplement', repeat_file=None,
                server_options=('--max-num-seqs 256', '--gpu-memory-utilization 0.90'),
                model_path='/models/Qwen4-35B-A3B-FP8', server_executable='/venv/bin/vllm',
                server_environment=('CUDA_VISIBLE_DEVICES=0',),
            )
            notes = (kit / 'RUN_NOTES.md').read_text()

            self.assertIn('python3 run_extraction.py', notes)
            self.assertIn('--max-tokens 2000 --seed 20261122 --concurrency 8', notes)
            self.assertIn("--extra-body '{\"chat_template_kwargs\":{\"enable_thinking\":false}}'", notes)
            self.assertIn('--max-model-len 16384', notes)
            self.assertIn('CUDA_VISIBLE_DEVICES=0 /venv/bin/vllm serve /models/Qwen4-35B-A3B-FP8', notes)
            self.assertIn('chain-llm-results-supplement', notes)
            self.assertIn('Qwen4-35B-A3B-FP8', notes)
            self.assertIn('resume by rerunning the same command', notes)
            self.assertNotIn('--concurrency 1', notes)

    def test_generated_run_notes_include_repeat_command_when_provided(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            kit = Path(temporary_directory)
            write_kit_docs(
                kit, {'records': 3}, 'Qwen3.8-27B', 'http://localhost:8000/v1',
                'chain-llm-results', repeat_count=1, repeat_digest='a' * 64,
                repeat_file='inputs_repeat.jsonl.gz',
            )
            notes = (kit / 'RUN_NOTES.md').read_text()

            self.assertIn('--inputs inputs_repeat.jsonl.gz', notes)
            self.assertIn('--concurrency 1', notes)
