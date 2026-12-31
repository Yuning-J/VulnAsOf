"""Build the publication-day model kit for the fixed decision-chain cohort."""
import argparse
import csv
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import date
import gzip
import hashlib
import json
import multiprocessing
from pathlib import Path
import shutil
import shlex
from types import SimpleNamespace

import numpy as np

from experiments.decision_chain_inputs import FIRST, PUBLICATION_LAST, RELEASE_PIN, cohort_columns, inventory_index, verify_file
from experiments.extraction.run_extraction import iter_jsonl
from experiments.matching_inputs import load_dictionary, read_records
from experiments.stage3_dictionary import REPRESENTATIVE_NOTE
from experiments.stage3_evaluate_replies import classify_reply
from experiments.stage3_inputs import POST_RELEASE, load_descriptions, read_alias_observations, recovery_facts
from experiments.stage3_kit import PROMPT, kit_file_digests, publication_order
from experiments.stage3_recovery import make_methods
from vulnasof.matching.candidate_retrieval import CandidateRetriever
from vulnasof.matching.llm_selection import model_input
from vulnasof.signals.files import sha256_file, write_csv, write_json
from vulnasof.sources.products import cpe_product


RESULTS = Path('results')
DESTINATION = RESULTS / 'chain_llm_kit_v1'
SUPPLEMENT_DESTINATION = RESULTS / 'chain_llm_kit_supplement_v1'
V1_KIT = DESTINATION / 'kit'
V1_SUMMARY = DESTINATION / 'summary.json'
REUSE_CSV = DESTINATION / 'reuse.csv'
STAGE3 = RESULTS / 'stage3'
ARCHIVE = STAGE3 / 'llm_kit'
REPLIES = STAGE3 / 'model_run/product_results/replies_main/outputs.jsonl'
SUPPLEMENT_RUN_INFO = RESULTS / 'chain_llm_replies_v1/RUN_INFO_qwen4.md'
SUPPLEMENT_MODEL = 'Qwen4-35B-A3B-FP8'
SUPPLEMENT_MODEL_PATH = 'models/Qwen4-35B-A3B-FP8'
SUPPLEMENT_VLLM = 'vllm'
SUPPLEMENT_BASE_URL = 'http://localhost:8020/v1'
SUPPLEMENT_RETURN_BRANCH = 'chain-llm-results-supplement'
REPEAT_SEED = 20261213
REPEAT_SIZE = 1000
RECORDS_PER_MINUTE = 76.9
PROTOCOL = {
    'model': 'Qwen3.8-27B', 'context_tokens': 16384, 'concurrency': 8, 'temperature': 0,
    'max_tokens': 2000, 'seed': 20261122, 'json_mode': True,
    'extra_body': {'chat_template_kwargs': {'enable_thinking': False}},
}
WORKER_INPUTS = None


def read_json(path):
    return json.loads(path.read_text())


def inventory_touching(candidates, products):
    return any(triple in products for triple in candidates)


def prompt_record_bytes(record):
    return json.dumps(record, ensure_ascii=False).encode('utf-8')


def reply_source(identifier, encoded, archived_digests, reply_ids, source):
    """Return the reply file and digest only for an exact archived record with a reply."""
    if identifier not in reply_ids:
        return None
    digest = hashlib.sha256(encoded).hexdigest()
    if digest == archived_digests.get(identifier):
        return source, digest
    return None


def read_reuse_digests(path):
    digests = {}
    with path.open(newline='') as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != ['cve', 'reply_source', 'input_sha256']:
            raise ValueError(f'Unexpected reuse CSV columns: {reader.fieldnames}')
        for row in reader:
            identifier = row['cve']
            digest = row['input_sha256']
            if identifier in digests:
                raise ValueError(f'Duplicate reused CVE: {identifier}')
            if len(digest) != 64:
                raise ValueError(f'Invalid reuse input digest for {identifier}')
            digests[identifier] = digest
    return digests


def load_supplement_records(reuse_path, archive_inputs):
    expected = read_reuse_digests(reuse_path)
    found = set()
    records = []
    with gzip.open(archive_inputs, 'rb') as handle:
        for line in handle:
            record = json.loads(line)
            identifier = record['cve_id']
            if identifier not in expected:
                continue
            if identifier in found:
                raise ValueError(f'Duplicate Stage 3 kit record: {identifier}')
            encoded = line.removesuffix(b'\n')
            digest = hashlib.sha256(encoded).hexdigest()
            if digest != expected[identifier]:
                raise ValueError(f'Stage 3 kit record digest mismatch: {identifier}')
            found.add(identifier)
            records.append((identifier, line))
    missing = expected.keys() - found
    if missing:
        raise ValueError(f'Reused CVEs missing from Stage 3 kit: {len(missing)}')
    if len(records) != len(expected):
        raise ValueError('Supplement record count differs from reuse.csv')
    return records, expected


def write_supplement_inputs(path, records):
    with path.open('wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as handle:
        for _, line in records:
            if line.endswith(b'\n'):
                handle.write(line)
            else:
                handle.write(line + b'\n')


def read_kit_identifiers(path):
    identifiers = set()
    with gzip.open(path, 'rb') as handle:
        for line in handle:
            identifier = json.loads(line)['cve_id']
            if identifier in identifiers:
                raise ValueError(f'Duplicate kit CVE: {identifier}')
            identifiers.add(identifier)
    return identifiers


def validate_supplement_coverage(supplement_ids, reuse_ids, v1_ids, v1_summary):
    counts = v1_summary['counts']
    if supplement_ids != reuse_ids:
        raise ValueError('Supplement CVEs differ from reuse.csv')
    if len(v1_ids) != counts['new']:
        raise ValueError('V1 kit record count differs from its summary')
    if len(reuse_ids) != counts['reused']:
        raise ValueError('Reuse CSV count differs from the v1 summary')
    overlap = supplement_ids & v1_ids
    if overlap:
        raise ValueError(f'Supplement overlaps the v1 kit: {len(overlap)} CVEs')
    combined = supplement_ids | v1_ids
    if len(combined) != counts['inventory_touching']:
        raise ValueError('Supplement and v1 kit do not cover all inventory-touching CVEs')
    if len(supplement_ids) + len(v1_ids) != len(combined):
        raise ValueError('Supplement and v1 kit are not disjoint')
    return {
        'supplement_records': len(supplement_ids), 'v1_kit_records': len(v1_ids),
        'intersection': len(overlap), 'combined_records': len(combined),
        'inventory_touching_records': counts['inventory_touching'],
        'disjoint': True, 'covers_all_inventory_touching': True,
    }


def load_archive(digests):
    manifest_path = ARCHIVE / 'manifest.json'
    run_path = REPLIES.parent / 'run_manifest.json'
    digests[str(manifest_path)] = sha256_file(manifest_path)
    digests[str(run_path)] = sha256_file(run_path)
    manifest, run = read_json(manifest_path), read_json(run_path)
    for name in ('inputs.jsonl.gz', 'prompt.txt', 'run_extraction.py'):
        path = ARCHIVE / name
        digests[str(path)] = verify_file(path, manifest['files'][name]['sha256'])
    for key, path in (('inputs', ARCHIVE / 'inputs.jsonl.gz'), ('prompt', ARCHIVE / 'prompt.txt')):
        if digests[str(path)] != run[key + '_sha256']:
            raise ValueError(f'Stage 3 run {key} differs from the archived kit')
    if (ARCHIVE / 'prompt.txt').read_text() != PROMPT + REPRESENTATIVE_NOTE:
        raise ValueError('Frozen Stage 3 prompt differs from the archive')
    if run['model'] != PROTOCOL['model']:
        raise ValueError('Stage 3 model mismatch')
    for key, value in run['request'].items():
        if PROTOCOL[key] != value:
            raise ValueError(f'Stage 3 request setting mismatch: {key}')
    digests[str(REPLIES)] = verify_file(REPLIES, run['outputs_sha256'])

    archived = {}
    with gzip.open(ARCHIVE / 'inputs.jsonl.gz', 'rb') as handle:
        for line in handle:
            identifier = json.loads(line)['cve_id']
            if identifier in archived:
                raise ValueError(f'Duplicate archived kit record: {identifier}')
            archived[identifier] = hashlib.sha256(line.removesuffix(b'\n')).hexdigest()
    replies = {}
    for row in iter_jsonl(REPLIES):
        identifier = row['cve_id']
        if identifier not in archived or identifier in replies:
            raise ValueError(f'Foreign or duplicate archived reply: {identifier}')
        replies[identifier] = row
    return manifest, archived, replies


def load_cohort(digests):
    release = RESULTS / 'epss/release'
    manifest_path = release / 'manifest.json'
    chain_path = RESULTS / 'decision_chain/inputs.json'
    digests[str(manifest_path)] = verify_file(manifest_path, RELEASE_PIN)
    digests[str(chain_path)] = sha256_file(chain_path)
    chain = read_json(chain_path)
    if chain['release_manifest_sha256'] != RELEASE_PIN:
        raise ValueError('Decision-chain release pin mismatch')
    manifest = read_json(manifest_path)
    catalog_path = release / 'catalog.npz'
    digests[str(catalog_path)] = verify_file(catalog_path, manifest['files']['catalog.npz'])
    with np.load(catalog_path, allow_pickle=False) as archive:
        cohort = cohort_columns(SimpleNamespace(catalog={
            'published': archive['published'], 'identifiers': archive['identifiers'],
        }))
        published = archive['published']
    if len(cohort) != chain['counts']['cohort_cves']:
        raise ValueError('Decision-chain cohort count mismatch')

    records_path = RESULTS / 'stage2/records.jsonl'
    digests[str(records_path)] = verify_file(records_path, chain['stage2']['records.jsonl'])
    records, seen = [], set()
    for record in read_records(records_path):
        if record.identifier in cohort:
            column = cohort[record.identifier]
            if record.identifier in seen or record.column != column or record.published != published[column]:
                raise ValueError(f'Decision-chain cohort record differs: {record.identifier}')
            records.append(record)
            seen.add(record.identifier)

    description_path = release / 'descriptions.jsonl'
    digests[str(description_path)] = verify_file(description_path, manifest['files']['descriptions.jsonl'])
    descriptions = load_descriptions(description_path, set(cohort.values()))
    return sorted(records, key=publication_order), cohort.keys() - seen, descriptions, chain


def load_retrieval(chain, manifest, digests):
    dictionary_path = RESULTS / 'stage2/dictionary.jsonl'
    settings_path = STAGE3 / 'frozen_settings.json'
    aliases_path = STAGE3 / 'alias_observations.jsonl'
    reps_path = STAGE3 / 'dictionary_representatives.jsonl'
    artifacts_path = STAGE3 / 'artifacts.json'
    digests[str(artifacts_path)] = sha256_file(artifacts_path)
    artifacts = read_json(artifacts_path)
    digests[str(dictionary_path)] = verify_file(dictionary_path, chain['stage2']['dictionary.jsonl'])
    digests[str(settings_path)] = verify_file(settings_path, manifest['frozen_settings_sha256'])
    digests[str(aliases_path)] = verify_file(aliases_path, chain['stage3']['alias_observations.jsonl'])
    digests[str(reps_path)] = verify_file(reps_path, artifacts[reps_path.name]['sha256'])

    dictionary = load_dictionary(dictionary_path)
    settings = read_json(settings_path)
    observations = list(read_alias_observations(aliases_path))
    _, recovery = make_methods(dictionary, observations, settings)
    retriever = CandidateRetriever(dictionary, recovery, settings['candidate_limit'], settings['candidate_pool'])
    representatives = {}
    with reps_path.open() as handle:
        for line in handle:
            triple, created, name = json.loads(line)
            product = tuple(triple)
            if product in dictionary.entries:
                if created != dictionary.entries[product] or cpe_product(name) != product:
                    raise ValueError(f'Stage 3 dictionary representative differs: {product}')
                representatives[product] = name
    return retriever, representatives


def load_inventory(digests):
    path = RESULTS / 'decision_chain/inventories.json'
    digests[str(path)] = sha256_file(path)
    inventory = read_json(path)
    if len(inventory['sampled']) != 200 or len(inventory['named']) != 3:
        raise ValueError('Expected 200 sampled inventories and three named inventories')
    return set(inventory_index({**inventory['sampled'], **inventory['named']}))


def init_worker(inputs):
    global WORKER_INPUTS
    WORKER_INPUTS = inputs


def build_record(record):
    retriever, representatives, descriptions, products = WORKER_INPUTS
    touches = None
    try:
        facts = recovery_facts(record, record.published, descriptions)
        candidates = retriever.retrieve(facts, record.published)
        touches = inventory_touching(candidates, products)
        supplied = model_input(facts, candidates)
        for candidate in supplied['candidates']:
            candidate['cpe_name'] = representatives[cpe_product(candidate['cpe_name'])]
        unknown = facts.description is None or facts.affected is None
        encoded = prompt_record_bytes({'cve_id': record.identifier, 'model_input': supplied, 'source_unknown': unknown})
    except (KeyError, TypeError, ValueError) as error:
        return touches, None, f'{type(error).__name__}: {error}', None
    details = (len(candidates), facts.description is None, facts.affected is None)
    return touches, encoded if touches else None, None, details


def repeat_rank(identifier):
    return hashlib.sha256(f'stage3-repeat:{REPEAT_SEED}:{identifier}'.encode()).digest()


def write_repeat(kit, identifiers):
    chosen = set(sorted(identifiers, key=repeat_rank)[:REPEAT_SIZE])
    path = kit / 'inputs_repeat.jsonl.gz'
    with gzip.open(kit / 'inputs.jsonl.gz', 'rb') as inputs, path.open('wb') as raw:
        with gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as output:
            for line in inputs:
                if json.loads(line)['cve_id'] in chosen:
                    output.write(line)
    return len(chosen), sha256_file(path)


def write_run_notes(kit, model, base_url, return_branch, repeat_file=None, server_options=(), server_note='',
                    model_path='/path/to/model', server_executable='vllm', server_environment=()):
    extra_body = json.dumps(PROTOCOL['extra_body'], separators=(',', ':'))
    max_model_len = PROTOCOL['context_tokens']
    port = base_url.split(':')[-1].split('/')[0]
    server_command = list(server_environment)
    server_command.append(f'{server_executable} serve {model_path}')
    server_command.extend((
        f'--served-model-name {model}', '--host 127.0.0.1',
        f'--port {port}', f'--max-model-len {max_model_len}',
    ))
    for option in server_options:
        server_command.append(option)
    rows = [
        '# Model run instructions', '',
        f'This kit contains {model} input records. Run from this directory. The client sends only '
        '`model_input` to the model; keep `cve_id` local for resume tracking.', '',
        '## Server', '',
        f'Serve the model with the served name `{model}` and `--max-model-len {max_model_len}`. '
        f'The client endpoint is `{base_url}`. {server_note}'.rstrip(), '',
        '```sh', ' '.join(server_command), '```', '',
        '## Extraction commands', '',
    ]
    command_settings = [
        f'--max-tokens {PROTOCOL["max_tokens"]}', f'--seed {PROTOCOL["seed"]}',
    ]
    main_command = [
        'python3 run_extraction.py', f'--base-url {base_url}', f'--model {model}',
        '--inputs inputs.jsonl.gz', '--prompt prompt.txt', '--output-dir replies_main',
        *command_settings, f'--concurrency {PROTOCOL["concurrency"]}',
        f'--extra-body {shlex.quote(extra_body)}',
    ]
    rows.extend(('Main run:', '', '```sh', ' '.join(main_command), '```'))
    if repeat_file is not None:
        repeat_command = [
            'python3 run_extraction.py', f'--base-url {base_url}', f'--model {model}',
            f'--inputs {repeat_file}', '--prompt prompt.txt', '--output-dir replies_repeat',
            *command_settings, '--concurrency 1', f'--extra-body {shlex.quote(extra_body)}',
        ]
        rows.extend(('', 'Concurrency-1 repeat subset:', '', '```sh', ' '.join(repeat_command), '```'))
    rows.extend((
        '', 'If a run stops, resume by rerunning the same command. Completed records are skipped.', '',
        '## Results', '',
        f'Return `replies_main/` and the server run information to the private repository '
        f'`Yuning-J/VulnAsOf` on branch `{return_branch}`.',
    ))
    (kit / 'RUN_NOTES.md').write_text('\n'.join(rows) + '\n')


def write_kit_docs(kit, counts, model, base_url, return_branch, repeat_count=None, repeat_digest=None,
                   repeat_file=None, server_options=(), server_note='', model_path='/path/to/model',
                   server_executable='vllm', server_environment=()):
    write_run_notes(
        kit, model, base_url, return_branch, repeat_file, server_options, server_note,
        model_path, server_executable, server_environment,
    )
    rows = [
        '# Decision-chain publication-day model inputs', '',
        f'The main JSONL gzip contains {counts["records"]:,} CVEs requiring a reply. The client sends '
        'only `model_input` to the model. Apply the existing Stage 3 strict parser and quotation check to replies.',
        '', f'The model is `{model}`. Run instructions are in [RUN_NOTES.md](RUN_NOTES.md).',
    ]
    if repeat_file is not None:
        rows.extend((
            '', f'The repeat gzip contains {repeat_count:,} byte-identical rows from the main input. '
            f'Its SHA-256 is `{repeat_digest}`.',
        ))
    else:
        rows.extend(('', 'This supplement has no repeat subset; the Qwen4 concurrency-1 repeat already exists.'))
    (kit / 'README.md').write_text('\n'.join(rows) + '\n')


def build_outputs(kit, records, missing, processed, archived, replies):
    counts, kit_counts, statuses = Counter(), Counter(), Counter()
    strata = defaultdict(Counter)
    failures, reuse, new = [], [], []
    for identifier in sorted(missing):
        failures.append({'cve': identifier, 'reason': 'No Stage 2 record for cohort CVE', 'inventory_touching': None})
    with (kit / 'inputs.jsonl.gz').open('wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as handle:
        for index, (record, result) in enumerate(zip(records, processed, strict=True), 1):
            if index % 10000 == 0:
                print(f'Processed {index:,}/{len(records):,} cohort records', flush=True)
            touches, encoded, error, details = result
            counts['rejected'] += bool(record.rejected)
            if touches:
                counts['inventory_touching'] += 1
                label = 'kev' if record.kev else 'non_kev'
                strata[str(date.fromordinal(record.published).year)][label] += 1
            elif touches is False:
                counts['no_inventory_candidate'] += 1
            if error:
                failures.append({'cve': record.identifier, 'reason': error, 'inventory_touching': touches})
                continue
            if not touches:
                continue
            match = reply_source(record.identifier, encoded, archived, replies, str(REPLIES))
            if match:
                reuse.append((record.identifier, *match))
                row = json.loads(encoded)
                _, status, _ = classify_reply(replies[record.identifier], row['model_input'], row['source_unknown'])
                statuses[status] += 1
                continue
            handle.write(encoded + b'\n')
            new.append(record.identifier)
            candidates, unknown_description, unknown_affected = details
            kit_counts.update(records=1, kev=bool(record.kev), post_model_release=record.published >= POST_RELEASE,
                              unknown_description=unknown_description, unknown_affected=unknown_affected,
                              no_candidates=0, candidates=candidates)
    counts.update(cohort=len(records) + len(missing), reused=len(reuse), new=len(new), could_not_build=len(failures))
    write_csv(kit.parent / 'reuse.csv', ('cve', 'reply_source', 'input_sha256'), reuse)
    return counts, strata, failures, statuses, kit_counts, new


def write_report(destination, summary):
    counts = summary['counts']
    rows = [
        '# Decision-chain publication-day model kit', '',
        f'The cohort contains **{counts["cohort"]:,}** CVEs, including {counts["rejected"]:,} with a rejection date.',
        f'**{counts["inventory_touching"]:,}** have a top-20 publication-day candidate in at least one of the 203 inventories.',
        f'**{counts["no_inventory_candidate"]:,}** have no inventory candidate and need no reply.', '',
        '| Publication year | KEV | Non-KEV | Total |', '|---|---:|---:|---:|',
    ]
    for year, row in sorted(summary['inventory_touching_by_publication_year'].items()):
        rows.append(f'| {year} | {row["kev"]:,} | {row["non_kev"]:,} | {row["kev"] + row["non_kev"]:,} |')
    rows.extend((
        '', f'**{counts["reused"]:,}** reuse a Stage 3 reply and **{counts["new"]:,}** need a new reply.',
        f'The main run would take about **{summary["estimated_main_hours"]:.2f} hours** '
        f'at {RECORDS_PER_MINUTE} records/minute and concurrency 8. The concurrency-1 repeat is separate.',
        f'The [kit](kit/) occupies {summary["kit_bytes"]:,} bytes, including '
        f'{summary["main_gzip_bytes"]:,} bytes for the main gzip. No model was called.', '',
        'Reuse compares SHA-256 over the complete UTF-8 JSONL record, excluding its line terminator. '
        'Archived replies retain their status under the Stage 3 strict parser and quotation check.', '',
        '| Archived reply status | CVEs |', '|---|---:|',
    ))
    for status, count in sorted(summary['reused_reply_statuses'].items()):
        rows.append(f'| {status} | {count:,} |')
    rows.extend(('', f'**{counts["could_not_build"]:,}** CVEs could not be built.'))
    for failure in summary['could_not_build']:
        rows.append(f'- {failure["cve"]} — {failure["reason"]}')
    rows.extend(('', 'The [checksum file](SHA256SUMS) includes the digests of this report and [summary](summary.json).'))
    for label, key in (('Input', 'input_sha256'), ('Output', 'output_sha256')):
        rows.extend(('', f'## {label} SHA-256', '', '| Path or source | SHA-256 |', '|---|---|'))
        for path, digest in summary[key].items():
            rows.append(f'| \x60{path}\x60 | \x60{digest}\x60 |')
    (destination / 'REPORT.md').write_text('\n'.join(rows) + '\n')


def write_supplement_report(destination, summary):
    coverage = summary['coverage']
    rows = [
        '# Decision-chain Qwen4 supplement kit', '',
        f'The supplement contains **{summary["counts"]["records"]:,}** Stage 3 input records reused by '
        'the Qwen3.8 run. Every record SHA-256 matches its row in the v1 `reuse.csv`.', '',
        '| Coverage check | CVEs |', '|---|---:|',
        f'| Existing v1 kit | {coverage["v1_kit_records"]:,} |',
        f'| Supplement | {coverage["supplement_records"]:,} |',
        f'| Intersection | {coverage["intersection"]:,} |',
        f'| Combined | {coverage["combined_records"]:,} |',
        f'| Inventory-touching CVEs | {coverage["inventory_touching_records"]:,} |', '',
        'The supplement and v1 kit are disjoint and together cover all inventory-touching CVEs.',
        f'The [kit](kit/) occupies {summary["kit_bytes"]:,} bytes, including '
        f'{summary["inputs_gzip_bytes"]:,} bytes for `inputs.jsonl.gz`. No model was called.', '',
        '## Input SHA-256', '', '| Path | SHA-256 |', '|---|---|',
    ]
    for path, digest in summary['input_sha256'].items():
        rows.append(f'| `{path}` | `{digest}` |')
    rows.extend(('', '## Supplement output SHA-256', '', '| File | SHA-256 |', '|---|---|'))
    for path, digest in summary['output_sha256'].items():
        rows.append(f'| `{path}` | `{digest}` |')
    rows.extend(('', 'The [checksum file](SHA256SUMS) also includes this report and `summary.json`.'))
    (destination / 'REPORT.md').write_text('\n'.join(rows) + '\n')


def write_checksums(destination):
    checksums = {}
    for path in sorted(destination.rglob('*')):
        if path.is_file() and path.name != 'SHA256SUMS':
            checksums[str(path.relative_to(destination))] = sha256_file(path)
    with (destination / 'SHA256SUMS').open('w') as handle:
        for name, digest in sorted(checksums.items()):
            handle.write(f'{digest}  {name}\n')


def build_supplement(return_branch):
    if SUPPLEMENT_DESTINATION.exists():
        raise FileExistsError(f'Supplement destination already exists: {SUPPLEMENT_DESTINATION}')
    stage3_manifest = read_json(ARCHIVE / 'manifest.json')
    v1_manifest = read_json(V1_KIT / 'manifest.json')
    v1_summary = read_json(V1_SUMMARY)
    for name in ('inputs.jsonl.gz', 'prompt.txt', 'run_extraction.py'):
        verify_file(ARCHIVE / name, stage3_manifest['files'][name]['sha256'])
        verify_file(V1_KIT / name, v1_manifest['files'][name]['sha256'])
    if sha256_file(REUSE_CSV) != v1_summary['output_sha256']['reuse.csv']:
        raise ValueError('Reuse CSV differs from the v1 summary digest')
    records, reuse_digests = load_supplement_records(REUSE_CSV, ARCHIVE / 'inputs.jsonl.gz')
    supplement_ids = set()
    for identifier, _ in records:
        supplement_ids.add(identifier)
    v1_ids = read_kit_identifiers(V1_KIT / 'inputs.jsonl.gz')
    coverage = validate_supplement_coverage(supplement_ids, reuse_digests.keys(), v1_ids, v1_summary)
    for name in ('prompt.txt', 'run_extraction.py'):
        if (ARCHIVE / name).read_bytes() != (V1_KIT / name).read_bytes():
            raise ValueError(f'Supplement source differs from the v1 kit: {name}')

    input_paths = [
        REUSE_CSV, V1_KIT / 'inputs.jsonl.gz', V1_KIT / 'prompt.txt', V1_KIT / 'run_extraction.py',
        V1_SUMMARY, ARCHIVE / 'inputs.jsonl.gz', ARCHIVE / 'manifest.json',
        SUPPLEMENT_RUN_INFO, Path('results/tasks/TASK_chain_llm_supplement_kit.md'),
    ]
    input_digests = {}
    for path in input_paths:
        input_digests[str(path)] = sha256_file(path)

    SUPPLEMENT_DESTINATION.mkdir()
    kit = SUPPLEMENT_DESTINATION / 'kit'
    kit.mkdir()
    write_supplement_inputs(kit / 'inputs.jsonl.gz', records)
    for name in ('prompt.txt', 'run_extraction.py'):
        shutil.copyfile(V1_KIT / name, kit / name)
    counts = {'records': len(records)}
    server_options = ('--max-num-seqs 256', '--gpu-memory-utilization 0.90')
    server_note = (
        'Use card 0 and the Qwen4 serving settings recorded in '
        '`results/chain_llm_replies_v1/RUN_INFO_qwen4.md`: the FP8 model, 256 maximum sequences, '
        'and 0.90 GPU memory utilization, with reasoning and tool parsers, FP8 KV cache, and prefix '
        'caching disabled.'
    )
    write_kit_docs(
        kit, counts, SUPPLEMENT_MODEL, SUPPLEMENT_BASE_URL, return_branch,
        repeat_file=None, server_options=server_options, server_note=server_note,
        model_path=SUPPLEMENT_MODEL_PATH, server_executable=SUPPLEMENT_VLLM,
        server_environment=('CUDA_VISIBLE_DEVICES=0',),
    )

    protocol = dict(PROTOCOL)
    protocol['model'] = SUPPLEMENT_MODEL
    write_json(kit / 'manifest.json', {
        'schema': 1, 'counts': counts, 'protocol': protocol,
        'server': {
            'served_name': SUPPLEMENT_MODEL, 'base_url': SUPPLEMENT_BASE_URL,
            'max_model_len': protocol['context_tokens'], 'max_num_seqs': 256,
            'gpu_memory_utilization': 0.90,
        },
        'sampling': {'repeat_records': 0, 'repeat_concurrency': None, 'repeat_rule': None},
        'source': {
            'input_archive': str(ARCHIVE / 'inputs.jsonl.gz'),
            'reuse_csv': str(REUSE_CSV),
            'input_record_digest': 'SHA-256 over each UTF-8 JSONL record, excluding its line terminator.',
        },
        'identifier_policy': stage3_manifest['identifier_policy'],
        'title_policy': stage3_manifest['title_policy'],
        'frozen_settings_sha256': stage3_manifest['frozen_settings_sha256'],
        'dictionary_source_sha256': stage3_manifest['dictionary_source_sha256'],
        'cpe_name_policy': stage3_manifest['cpe_name_policy'],
        'files': kit_file_digests(kit),
    })
    output_digests = {}
    for path in sorted(kit.iterdir()):
        if path.is_file():
            output_digests[str(path.relative_to(SUPPLEMENT_DESTINATION))] = sha256_file(path)
    summary = {
        'counts': counts, 'coverage': coverage, 'kit_bytes': 0, 'inputs_gzip_bytes': 0,
        'input_sha256': dict(sorted(input_digests.items())),
        'output_sha256': dict(sorted(output_digests.items())),
    }
    summary['kit_bytes'] = sum(path.stat().st_size for path in kit.iterdir() if path.is_file())
    summary['inputs_gzip_bytes'] = (kit / 'inputs.jsonl.gz').stat().st_size
    write_supplement_report(SUPPLEMENT_DESTINATION, summary)
    write_json(SUPPLEMENT_DESTINATION / 'summary.json', summary)
    write_checksums(SUPPLEMENT_DESTINATION)
    print({'counts': counts, 'coverage': coverage, 'kit_bytes': summary['kit_bytes']}, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workers', type=int, default=1, help='Number of offline retrieval workers')
    parser.add_argument('--supplement', action='store_true', help='Build the Qwen4 input supplement')
    parser.add_argument('--return-branch', required=True, help='Branch for returning the model results')
    args = parser.parse_args()
    if args.supplement:
        if args.return_branch != SUPPLEMENT_RETURN_BRANCH:
            parser.error(f'--supplement requires --return-branch {SUPPLEMENT_RETURN_BRANCH}')
        try:
            build_supplement(args.return_branch)
        except (FileExistsError, ValueError) as error:
            parser.error(str(error))
        return
    if args.workers < 1:
        parser.error('--workers must be positive')
    if DESTINATION.exists():
        parser.error(f'Destination already exists: {DESTINATION}')
    DESTINATION.mkdir()
    kit = DESTINATION / 'kit'
    kit.mkdir()
    digests = {}
    manifest, archived, replies = load_archive(digests)
    records, missing, descriptions, chain = load_cohort(digests)
    retriever, representatives = load_retrieval(chain, manifest, digests)
    products = load_inventory(digests)
    for path in (Path(__file__).relative_to(Path.cwd()), RESULTS / 'tasks/TASK_chain_llm_kit.md',
                 REPLIES.parent.parent / 'RUN_INFO_product.md'):
        digests[str(path)] = sha256_file(path)

    print(f'Loaded {len(records):,} projected cohort records and {len(products):,} inventory triples', flush=True)
    inputs = retriever, representatives, descriptions, products
    if args.workers == 1:
        init_worker(inputs)
        results = build_outputs(kit, records, missing, map(build_record, records), archived, replies)
    else:
        with ProcessPoolExecutor(max_workers=args.workers, mp_context=multiprocessing.get_context('fork'),
                                 initializer=init_worker, initargs=(inputs,)) as pool:
            processed = pool.map(build_record, records, chunksize=64)
            results = build_outputs(kit, records, missing, processed, archived, replies)

    counts, strata, failures, statuses, kit_counts, new = results
    repeat_count, repeat_digest = write_repeat(kit, new)
    for name in ('prompt.txt', 'run_extraction.py'):
        shutil.copyfile(ARCHIVE / name, kit / name)
    write_kit_docs(
        kit, kit_counts, PROTOCOL['model'], 'http://localhost:8000/v1', args.return_branch,
        repeat_count, repeat_digest, 'inputs_repeat.jsonl.gz',
        server_options=(
            '--tensor-parallel-size 2', '--dtype bfloat16',
            '--limit-mm-per-prompt \'{"image":0,"video":0}\'',
            '--gpu-memory-utilization 0.90', '--disable-custom-all-reduce',
        ),
        server_note='Use the Qwen3.8 BF16 two-GPU settings in the Stage 3 run information.',
    )

    for key in ('identifier_policy', 'title_policy', 'frozen_settings_sha256', 'dictionary_source_sha256', 'cpe_name_policy'):
        if key not in manifest:
            raise ValueError(f'Missing Stage 3 manifest field: {key}')
    write_json(kit / 'manifest.json', {
        'schema': 1, 'first_day': str(date.fromordinal(FIRST)), 'last_day': str(date.fromordinal(PUBLICATION_LAST)),
        'model_release_day': str(date.fromordinal(POST_RELEASE)), 'counts': kit_counts, 'protocol': PROTOCOL,
        'sampling': {'repeat_seed': REPEAT_SEED, 'repeat_records': repeat_count, 'repeat_concurrency': 1,
                     'repeat_rule': 'Lowest SHA-256 of stage3-repeat:<seed>:<cve_id>, in main input order'},
        'identifier_policy': manifest['identifier_policy'], 'title_policy': manifest['title_policy'],
        'frozen_settings_sha256': manifest['frozen_settings_sha256'],
        'dictionary_source_sha256': manifest['dictionary_source_sha256'], 'cpe_name_policy': manifest['cpe_name_policy'],
        'files': kit_file_digests(kit),
    })
    years = {}
    for year in range(date.fromordinal(FIRST).year, date.fromordinal(PUBLICATION_LAST).year + 1):
        row = strata[str(year)]
        years[str(year)] = {'kev': row['kev'], 'non_kev': row['non_kev']}
    summary = {
        'counts': counts, 'inventory_touching_by_publication_year': years, 'could_not_build': failures,
        'reused_reply_statuses': statuses, 'estimated_main_hours': counts['new'] / RECORDS_PER_MINUTE / 60,
        'records_per_minute': RECORDS_PER_MINUTE, 'concurrency': PROTOCOL['concurrency'],
        'main_gzip_bytes': (kit / 'inputs.jsonl.gz').stat().st_size,
        'kit_bytes': sum(path.stat().st_size for path in kit.iterdir()), 'repeat_records': repeat_count,
        'input_sha256': dict(sorted(digests.items())), 'output_sha256': {},
    }
    checksums = summary['output_sha256']
    for path in sorted(DESTINATION.rglob('*')):
        if path.is_file():
            checksums[str(path.relative_to(DESTINATION))] = sha256_file(path)
    write_report(DESTINATION, summary)
    checksums['REPORT.md'] = sha256_file(DESTINATION / 'REPORT.md')
    summary_path = DESTINATION / 'summary.json'
    write_json(summary_path, summary)
    checksums[summary_path.name] = sha256_file(summary_path)
    with (DESTINATION / 'SHA256SUMS').open('w') as handle:
        for name, digest in sorted(checksums.items()):
            handle.write(f'{digest}  {name}\n')
    print(dict(counts), flush=True)


if __name__ == '__main__':
    main()
