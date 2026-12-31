"""Build frozen Stage-3 derivative kits with the first kit's text and redaction."""
import argparse
from functools import partial
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from experiments.decision_chain_inputs import verify_file
from experiments.extraction.run_extraction import iter_jsonl
from experiments.stage3_inputs import POST_RELEASE, recovery_facts
from experiments.stage3_kit import kit_file_digests
from experiments.stage3_paired_evaluation import KIT, STAGE3, read_json
from experiments.stage3_retrieval import DESTINATION, gzip_writer, load_study, run_chunks, saved_candidates, verified_freeze, write_row
from vulnasof.matching.candidate_reranking import prepend_candidates, rerank_saved
from vulnasof.matching.identifier_candidates import source_candidates
from vulnasof.matching.llm_selection import candidate_entries, redact_identifiers
from vulnasof.signals.files import sha256_file, write_json

RETRY_LIMIT = 50
RETRY_CONTEXT = 16384
RESPONSE_RESERVE = 2000
SERVER_TOKEN_RATIO = 1.23

RETRY_README = '''# 产品选择模型重试输入包

每行一个通过重试门槛的 2023 年非 KEV 开发集漏洞。首轮回复通过严格校验且选择了 `none`，发布日输入须有完整的 CNA/ADP 厂商和产品名，或描述抽取器识别的提及。沿用首轮提示词和脱敏规则，最多提供原检索器按原顺序返回的 50 个发布日 CPE 候选。客户端只发送 `model_input`，本地使用 `cve_id` 关联。数量和 SHA-256 见 `manifest.json`。

在实验室模型服务器上以 **16,384 token** 上下文启动原 Qwen 服务（vLLM 参数 `--max-model-len 16384`）。客户端并发为 **1**，输出上限 2,000 token，关闭思考模式。

```sh
python3 run_extraction.py --base-url http://localhost:8000/v1 --model Qwen3.8-27B \\
  --inputs inputs.jsonl.gz --prompt prompt.txt --output-dir replies \\
  --max-tokens 2000 --seed 20261122 --concurrency 1 \\
  --extra-body '{"chat_template_kwargs":{"enable_thinking":false}}'
```

保留 `replies/outputs.jsonl` 和 `replies/run_manifest.json`。在原仓库根目录严格解析并评价。

```sh
.venv/bin/python -m experiments.stage3_evaluate_retry --retry-replies PATH/outputs.jsonl --destination results/stage3/retry_evaluation_dev
```
'''


def load_representatives():
    path = STAGE3 / 'dictionary_representatives.jsonl'
    digest = verify_file(path, read_json(STAGE3 / 'artifacts.json')[path.name]['sha256'])
    representatives = {}
    for triple, created, cpe in iter_jsonl(path):
        representatives[tuple(triple)] = (created, cpe)
    return representatives, digest


def derived_row(original, triples, representatives, day, limit):
    """Keep the first kit's evidence. Render at most limit distinct dated entries."""
    triples = list(dict.fromkeys(map(tuple, triples)))[:limit]
    candidates = candidate_entries(triples)
    for candidate, triple in zip(candidates, triples, strict=True):
        created, cpe = representatives[triple]
        if created > day:
            raise ValueError(f'Future dictionary representative for {triple}')
        candidate['cpe_name'] = redact_identifiers(cpe)
    return {**original, 'model_input': {**original['model_input'], 'candidates': candidates}}


def write_derived_kit(destination, rows, readme, limit, metadata, first_kit=KIT):
    """Write first-kit formatted inputs and pin all shipped files."""
    if destination.exists():
        raise FileExistsError(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as directory:
        staged = Path(directory) / destination.name
        manifest = stage_derived_kit(staged, rows, readme, limit, metadata, first_kit)
        staged.rename(destination)
    return manifest


def stage_derived_kit(destination, rows, readme, limit, metadata, first_kit):
    destination.mkdir()
    manifest = read_json(first_kit / 'manifest.json')
    input_path = destination / 'inputs.jsonl.gz'
    keys = set()
    count = 0
    with input_path.open('wb') as raw, gzip_writer(raw) as handle:
        for row in rows:
            cve = row['cve_id']
            candidates = row['model_input']['candidates']
            if cve in keys or len(candidates) > limit:
                raise ValueError(f'Duplicate CVE or candidate cap exceeded for {cve}')
            keys.add(cve)
            count += len(candidates)
            handle.write((json.dumps(row, ensure_ascii=False) + '\n').encode())
    for name in ('prompt.txt', 'run_extraction.py'):
        verify_file(first_kit / name, manifest['files'][name]['sha256'])
        shutil.copyfile(first_kit / name, destination / name)
    (destination / 'README.md').write_text(readme)
    kit_manifest = {
        'schema': manifest['schema'], 'first_day': manifest['first_day'], 'last_day': manifest['last_day'],
        'model_release_day': manifest['model_release_day'],
        'first_kit_inputs_sha256': manifest['files']['inputs.jsonl.gz']['sha256'],
        'first_kit_manifest_sha256': sha256_file(first_kit / 'manifest.json'),
        'identifier_policy': manifest['identifier_policy'], 'title_policy': manifest['title_policy'],
        'cpe_name_policy': manifest['cpe_name_policy'], 'candidate_limit': limit,
        'counts': {'records': len(keys), 'candidates': count}, **metadata,
        'files': kit_file_digests(destination),
    }
    write_json(destination / 'manifest.json', kit_manifest)
    return kit_manifest


def estimate_prompt_tokens(system_prompt, supplied):
    user_content = json.dumps(supplied, ensure_ascii=False)
    return (len(system_prompt) + len(user_content) + 3) // 4


def rank_unscored(study, record, chosen, limit):
    day, cve = record.published, record.identifier
    facts = recovery_facts(record, day, study.descriptions)
    ranked = saved_candidates(study.inputs[cve])
    if chosen['variant'] in (2, 3):
        ranked = rerank_saved(study.retriever, facts, day, ranked, chosen['weights'], limit)
    if chosen['variant'] in (1, 3):
        state = study.identifier_states.get(cve, {})
        identifiers = source_candidates(study.retriever.dictionary, day, state.get('affected', ()),
                                       state.get('applicability', ()))
        ranked = prepend_candidates(identifiers.candidates, ranked, limit)
    return ranked


def write_unscored_chunk(study, chosen, limit, records, path):
    with path.open('wb') as raw, gzip_writer(raw) as handle:
        for index, record in enumerate(records, 1):
            ranked = rank_unscored(study, record, chosen, limit)
            write_row(handle, {'cve': record.identifier, 'chosen': ranked})
            if index % 500 == 0:
                print(f'Kit v2 {path.stem}: {index}/{len(records)}', flush=True)


def fill_v2_unscored(study, scores, chosen, limit, retrieval_directory, workers):
    unscored = []
    for record in study.records:
        if record.identifier in scores:
            continue
        if record.truth:
            raise ValueError(f'Missing frozen ranking for {record.identifier}')
        unscored.append(record)
    if unscored:
        with TemporaryDirectory(dir=retrieval_directory) as directory:
            write_chunk = partial(write_unscored_chunk, study, chosen, limit)
            for row in run_chunks(unscored, write_chunk, Path(directory), workers):
                scores[row['cve']] = row['chosen']


def v2_rows(study, scores, limit, representatives):
    for record in study.records:
        cve = record.identifier
        yield derived_row(study.inputs[cve], scores[cve], representatives, record.published, limit)


def build_v2(retrieval_directory, destination, workers=5):
    """Materialize v2 only when the frozen pooled KEV uplift passes the gate."""
    protocol = read_json(retrieval_directory / 'protocol.json')
    frozen, receipt = verified_freeze(retrieval_directory, protocol)
    heldout = read_json(retrieval_directory / 'heldout.json')
    if heldout['frozen_settings_sha256'] != receipt['frozen_settings_sha256']:
        raise ValueError('Held-out evaluation and freeze differ')
    if not heldout['kit_v2_gate_passed']:
        return None
    verified_lists = (
        ('development_candidates.jsonl.gz', frozen['development_candidates_sha256']),
        ('heldout_candidates.jsonl.gz', heldout['heldout_candidates_sha256']),
    )
    scores = {}
    for name, digest in verified_lists:
        path = retrieval_directory / name
        verify_file(path, digest)
        for row in iter_jsonl(path):
            if row['cve'] in scores:
                raise ValueError(f"Repeated frozen ranking for {row['cve']}")
            scores[row['cve']] = row['chosen']
    study = load_study(retrieval_directory, protocol, only_development=False)
    if study.pins != frozen['input_sha256']:
        raise ValueError('Kit inputs and frozen study digests differ')
    representatives, dictionary_digest = load_representatives()
    limit = protocol['candidate_limit']
    readme = (KIT / 'README.md').read_text()
    readme = readme.replace('# 产品选择模型输入包', '# 产品选择模型输入包 v2', 1)
    readme = readme.replace('本包只准备输入，未运行模型。', '候选由冻结的检索变体生成。本包只准备输入，未运行模型。')
    readme = readme.replace('--replies PATH/outputs.jsonl --destination results/stage3/model_run',
                           '--inputs results/stage3/llm_kit_v2/inputs.jsonl.gz --replies PATH/outputs.jsonl --destination results/stage3/model_run_v2')
    fill_v2_unscored(study, scores, frozen['chosen'], limit, retrieval_directory, workers)
    manifest = write_derived_kit(destination, v2_rows(study, scores, limit, representatives),
        readme, limit, {'frozen_settings_sha256': receipt['frozen_settings_sha256'],
                        'dictionary_representatives_sha256': dictionary_digest,
                        'chosen': frozen['chosen'], 'sampling': read_json(KIT / 'manifest.json')['sampling']})
    if manifest['counts']['records'] != len(study.inputs):
        raise ValueError('Kit v2 CVE count differs from the first kit')
    return manifest


def main():
    parser = argparse.ArgumentParser(description='Build kit v2 if the frozen held-out gate passed.')
    parser.add_argument('--retrieval-directory', type=Path, default=DESTINATION)
    parser.add_argument('--destination', type=Path, default=STAGE3 / 'llm_kit_v2')
    arguments = parser.parse_args()
    manifest = build_v2(arguments.retrieval_directory, arguments.destination)
    if manifest is None:
        print('Kit v2 skipped because pooled KEV recall did not meet the frozen gate')
    else:
        print('Kit v2 records:', manifest['counts']['records'])


if __name__ == '__main__':
    main()
