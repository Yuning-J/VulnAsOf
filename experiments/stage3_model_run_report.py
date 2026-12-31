"""Render the Stage-3 Qwen evaluation report from the saved tables."""
import argparse
import csv
import json
from pathlib import Path

MODEL_RUN = Path('results/stage3/model_run')


def read_rows(directory, name):
    with (directory / name).open(newline='') as handle:
        return list(csv.DictReader(handle))


def table(headers, body):
    lines = ['| ' + ' | '.join(headers) + ' |', '| ' + ' | '.join(['---'] * len(headers)) + ' |']
    for row in body:
        lines.append('| ' + ' | '.join(map(str, row)) + ' |')
    return '\n'.join(lines)


def pct(value):
    return f'{100 * float(value):.1f}%' if value not in ('', None) else '—'


def delta(value):
    return f'{100 * float(value):+.1f}' if value not in ('', None) else '—'


def cell(row):
    return f"{pct(row['matchable_share'])} / {pct(row['micro_precision'])}"


def read_cohort_rows(directory, name):
    cohorts = {}
    for row in read_rows(directory, name):
        cohorts[(row['cohort'], row['publication_year'])] = row
    return cohorts


def render_report(directory):
    """Build the report from the paired evaluation and development summaries."""
    methods = {}
    for row in read_rows(directory, 'paired_methods.csv'):
        if row['denominator'] == 'full_kit':
            methods[(row['cohort'], row['publication_year'], row['method'])] = row
    retrieval = read_cohort_rows(directory, 'candidate_diagnostics.csv')
    flow = read_cohort_rows(directory, 'cohort_flow.csv')
    contrasts = read_cohort_rows(directory, 'paired_contrasts.csv')
    selection = [('kev', 'all', 'KEV 合计')]
    for cohort, label in (('kev', 'KEV'), ('kit_all', '全包')):
        selection.extend((cohort, str(year), f'{label} {year}') for year in range(2023, 2027))
    selection.extend((('kit_all', 'all', '全包合计'), ('post_model_release', 'all', '发布后子集'),
                      ('post_model_release_kev', 'all', '发布后 KEV')))
    report = ['''# Qwen 产品选择评价

使用原输入包和冻结的发布日规则，所有方法在同一批 CVE 上重新计分。评价目标是最终 NVD 的受影响产品三元组。命中任一真实产品即计为 CVE 可匹配，产品微平均精确率按所有输出三元组计算。它衡量产品级匹配，版本范围、配置适用性和实际部署在评价范围之外。全分母保留失败回复，另有仅含严格有效回复的同分母对照。没有最终 NVD 产品的 CVE 单列。

输入与回复来自 APTArena `extraction-product-kit` 的 `446b669` 和 `extraction-product-results` 的 `3f4fef88bd0f81276e474d1a65ebec50cebb2b99`。归档的 19 个 SHA-256 条目都通过。输入包、提示词和回复 SHA-256 与运行清单相符。Qwen3.8-27B 的运行记录为模型 revision `37561816`、vLLM 0.34.0、BF16、两卡张量并行、上下文 16,384。主运行并发 8、temperature 0、seed 20261122、JSON 模式、关闭思考、最多 2,000 输出 token。主运行 2026-11-23 10:01 至 20:08（UTC+8）。[服务端记录](product_results/RUN_INFO_product.md) · [运行清单](qwen_source_manifest.json) · [评价输入摘要](evaluation_manifest.json)

## 严格回复和评价分母
''']
    audit = json.loads((directory / 'evaluation_manifest.json').read_text())
    status = audit['status_counts']
    whole = flow[('kit_all', 'all')]
    post = flow[('post_model_release', 'all')]
    report.append(f'''46,692 条主运行回复与输入包逐条对齐。严格有效 **{status['valid']:,}** 条，其中 **{int(whole['valid_none']):,}** 条有效弃答、**{int(whole['valid_selected']):,}** 条有效选择。无效 **{status['invalid']:,}** 条，截断 **{status['truncated']:,}** 条，缺失与请求失败均为 0。197 条无效回复均未通过逐字引文校验；同一回复出现多处不合格引文时只计一条回复。

全包 **{int(whole['truth']):,} / {int(whole['input']):,}** 条有可评分真值。其余 **{int(whole['no_truth']):,}** 条中，**{int(whole['nonempty_no_truth']):,}** 条有有效非空选择，产物保留了这些输出供后续独立核验。发布后子集从套件预设的 **2026-08-14** 起算，**{int(post['truth']):,} / {int(post['input']):,}** 条能计分。全包是 KEV、分年抽样和发布后全量队列的并集。全包汇总是该套件的描述性结果。规则来自曾看过较晚年份的错误分析，模型使用固定提示词，检索深度试验不调整原回复。[回复解析记录](parse_summary.json) · [队列构成](cohort_flow.csv)

## 同一批 CVE 的发布日比较

每格为 **CVE 可匹配率 / 产品微平均精确率**。候选上限为 top-20 至少拥有一个真实产品的 CVE 比例。`规则+Qwen` 将描述规则的产品集合与模型选择取并集。完整表还保留 NVD CPE、CNA 精确匹配、别名、NVD+CNA、NVD+Qwen、top-1、top-20 全选、有效回复分母和全部整数计数。[完整方法对照](paired_methods.csv)
''')
    method_body = []
    for cohort, year, label in selection:
        key = (cohort, year)
        qwen = methods[(*key, 'llm-select')]
        ceiling = int(retrieval[key]['top20_hit'])
        method_body.append([label, qwen['eligible'], cell(qwen), cell(methods[(*key, 'cna-normalised')]),
                            cell(methods[(*key, 'description-candidates')]), cell(methods[(*key, 'description-candidates+llm-select')]),
                            pct(ceiling / int(qwen['eligible'])), pct(int(qwen['matched']) / ceiling) if ceiling else '—'])
    report.append(table(['队列', '有真值', 'Qwen', 'CNA 规范化', '描述规则', '规则+Qwen', '候选上限', 'Qwen 达到上限的比例'], method_body))
    report.append('''
## 逐 CVE 配对差值

差值取 Qwen 减描述规则。区间在同一批 CVE 上配对有放回抽样 10,000 次，seed 20261123，使用 95% 百分位区间。微平均精确率在每个复样里重新合计分子和分母。''')
    pairs_body = []
    for cohort, year, label in selection:
        row = contrasts[(cohort, year)]
        pairs_body.append([label, row['both_match'], row['only_rule'], row['only_model'], row['neither'],
            f"{delta(row['coverage_delta'])} [{delta(row['coverage_lower_95'])}, {delta(row['coverage_upper_95'])}]",
            f"{delta(row['micro_precision_delta'])} [{delta(row['micro_precision_lower_95'])}, {delta(row['micro_precision_upper_95'])}]"])
    report.append(table(['队列', '都命中', '仅规则', '仅 Qwen', '均未命中', '覆盖差值 pp [95% CI]', '精确率差值 pp [95% CI]'], pairs_body))
    report.append('''
## 原候选下的漏检位置

前两列为分母中失去候选的 CVE。后五列只统计已有正确候选的 CVE。有效回复中的“正确及错项”仍计为 CVE 命中，并拉低产品精确率。''')
    error_body = []
    for cohort, year, name in (('kit_all', 'all', '全包'), ('kev', 'all', 'KEV'), ('post_model_release', 'all', '发布后子集')):
        row = retrieval[(cohort, year)]
        diagnostics = [name]
        for field in ('no_dated_target', 'available_but_top20_missed',
                      'top20_hit_invalid_or_missing', 'top20_hit_valid_abstain', 'top20_hit_valid_wrong_selection',
                      'top20_hit_selected_mixed', 'top20_hit_selected_all_correct'):
            diagnostics.append(row[field])
        error_body.append(diagnostics)
    report.append(table(['队列', '字典尚无真值', '有真值但未入 top-20', '无有效回复', '弃答', '只选错项', '正确及错项', '只选正确项'], error_body))
    report.append('''
[原候选细分和固定深度指标](candidate_diagnostics.csv) · [逐 CVE 产品集合](per_cve_audit.jsonl.gz) · [独立重算](independent_check.json)

## 检索开发

开跑前已有原 Qwen 留出队列的试算，用户的研究记忆记录了这些数字。原候选和规则在此前已经固定。预检记录保留了本次产物出现的时间。本次只用 **2023 年非 KEV 且有真值** 的输入包条目做新深度开发，开发结果和固定原方法的正式评估各自记录。任务书要求变体冻结前未计算任何留出数字，这个全程时间顺序无法补立。此次检索开发没有使用留出标签选深度，也没有运行新检索器的留出检验或生成 kit v2。[预检记录](protocol_preflight.md)''')
    probe_summary = json.loads((directory / 'retrieval_development_summary.json').read_text())
    probe_body = []
    for row in read_rows(directory, 'retrieval_development_depth.csv'):
        probe_body.append([row['limit'], row['hit_cves'], pct(row['cve_recall']), pct(row['product_recall']),
            f"{float(row['mean_estimated_prompt_tokens']):,.0f}", row['max_estimated_prompt_tokens'], row['prompts_over_context_budget']])
    report.append(table(['前 K 个', '命中 CVE', 'CVE 召回', '产品召回', '估计平均 prompt token', '估计最大值', '超过输入预算'], probe_body))
    report.append(f'''
开发集共 **{probe_summary['eligible']:,}** 条。输入预算为 **14,384 token**，用提示词与模型输入 JSON 的字符数除以 4 向上取整作估计；实际运行还应使用服务器 tokenizer 核对，并计算聊天模板和保留的 2,000 输出 token。`K={probe_summary['development_choice']}` 是开发集上符合估计预算、覆盖最高的候选深度。400 是词法池大小，完整排名还包括原已有的规则补入项。[开发集深度表](retrieval_development_depth.csv)
''')
    report.append(table(['top-20 未命中类别', 'CVE'], sorted(probe_summary['miss_counts'].items())))
    calibration = json.loads((directory / 'retrieval_development_check.json').read_text())
    report.append(f'''
同一开发集上，原 top-20 的服务端实际 token 中位数为 **{calibration['top20_observed_prompt_tokens_median']:,}**，而字符估算为 **{calibration['top20_estimated_prompt_tokens_median']:,}**。实际与估算的逐例比值中位数为 **{calibration['top20_actual_divided_by_estimate_median']:.2f}**，全部开发样本的实际用量都高于估算。更大 K 的真实 token 数尚未测量。[开发集复核和 token 比较](retrieval_development_check.json)

优先改候选生成和排序。开发集 1,301 个 top-20 漏检里，有 936 个在发布日没有任何真值三元组可从字典取到。剩下 365 个里，143 个已经在排名池里，222 个从未进入池。先用发布时可见的 CNA 标识或明确的产品提及增加候选生成路径，再对已有池做排序。可在同一产品命名空间内比较 CNA 的 CPE、包标识和可追溯别名。单纯增大 K 到 100 能多找回 61 个 CVE，候选召回增加 2.5 个百分点，估计平均输入约为原来的 3.8 倍。较低成本的方案是保留 20 项作首轮，并在有明确产品证据但首轮弃答时测试 50 项的第二轮。后续以服务器 tokenizer 和严格解析后的端到端覆盖、精确率为验收指标。''')
    report.append('''
[逐条漏检与池内排名](retrieval_development_misses.csv) · [分类型示例](retrieval_development_examples.csv)

## 核验和复现检查

正式方法比较逐条核对了发布日期、输入描述、CNA/ADP 名称、来源未知状态和候选 CPE 首次创建是否晚于当日。独立脚本不导入评分或匹配器代码，从保存的产品集合复算 2024 年 KEV 的模型和规则命中及配对表。独立重算通过，原评分器的 20 个结果格全部一致。原仓库测试 421 项，产物内辅助测试 4 项。

1,000 条并发一复现输入已验证为同一主输入包的精确子集，散列抽样按原运行说明复算一致。复现回复由后续会话从相同 APTArena 分支提取至 `product_results/replies_repeat/`，这里的比较器会核对运行清单和 SHA-256，并分别报告原文一致、有效解析后的产品一致、覆盖和精确率差值。当前归档只包含主运行回复。[复现输入](inputs_repeat.jsonl.gz) · [复现比较器](compare_repeat.py)

## Code location

从 VulnAsOf 根目录运行以下命令。

```sh
model_run=results/stage3/model_run
main_run="$model_run/product_results/replies_main"
.venv/bin/python -m experiments.stage3_evaluate_replies --replies "$main_run/outputs.jsonl" --destination "$model_run"
.venv/bin/python -m experiments.stage3_paired_evaluation --run "$main_run"
.venv/bin/python -m experiments.stage3_retrieval_development
.venv/bin/python -m experiments.independent_stage3_model_run_check
.venv/bin/python -m experiments.stage3_model_run_report
```

复现回复归档后运行以下命令。[复现比较器](../../../experiments/stage3_compare_repeat.py)

```sh
.venv/bin/python -m experiments.stage3_compare_repeat --main "$main_run/outputs.jsonl" --repeat "$model_run/product_results/replies_repeat/outputs.jsonl"
```
''')
    return '\n\n'.join(report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, default=MODEL_RUN, help='Directory with the evaluation tables')
    args = parser.parse_args()
    (args.destination / 'REPORT.md').write_text(render_report(args.destination))


if __name__ == '__main__':
    main()
