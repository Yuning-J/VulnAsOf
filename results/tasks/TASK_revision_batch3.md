# TASK: revision batch 3 — within-cohort EPSS ranking (C1), admission accounting (B3), model versus first candidate (B4), simulated dispersion test (B5)

Do not commit. No network. No language-model calls. Work from the repository root. Follow the repository's style: explicit loops instead of comprehensions (generator expressions into reducers are fine), no inline imports, no nested functions, no patching of our own code in tests, descriptive names, comments that describe the code as it is. Code goes under `experiments/` (and `vulnasof/` where stated) and tests under `tests/`, never under `results/`.

Write every output to the new directory `results/revision_batch3_v1/` (refuse to run if it exists), one subdirectory per part. Do not modify any existing results directory. Never touch `results/stage1b/release`, `results/exploit_code/release`, `results/preferences`, `data/preferences`, `results/epss/release` (read only), the prospective freeze (`docs/freeze-record.json`, `docs/protocol.md` and whatever the freeze verification pins), or any day after 26 October 2026.

Every analysis here was chosen after earlier results were seen and is exploratory; say so in each report. Every definition below is fixed. Do not change one after reading a result; if one cannot be implemented as written, stop that part and report.

## C1. EPSS percentile within the publication cohort

Question: raw EPSS scores of new CVEs are low in absolute terms, so a raw-EPSS queue may place them behind older CVEs. Does ranking by the EPSS percentile within CVEs of the same publication week change day-executable coverage?

Ranking definition (primary, `EPSS-cohort`): on decision day t, take every CVE that is published, active under the dated status gate the existing rankings use, and present in day t's EPSS file. Group by publication week `(publication_day_index − 1) // 7` — check this gives Monday–Sunday weeks in the repository's day indexing and adjust the offset if not, reporting what you used. Within each group compute the mid-rank percentile of the day-t score (ties count half). Order the queue by that percentile, descending; ties use the existing rule (newest publication first, then identifier). CVEs with no score in day t's file come after all scored CVEs. Only day t's file is read. Secondary (one only, `EPSS-cohort-day`): the same with groups by publication day.

Implementation: add `EPSS-cohort` and `KEV-first-EPSS-cohort` (and the day variant) to `vulnasof/policies/ranking.py::decision_priorities` without changing the value of any existing priority. Before editing that file, check how the prospective freeze verifies code (`docs/freeze-record.json`, the analysis command). If editing `ranking.py` on main would alter anything the freeze pins or make the frozen analysis command refuse to run, implement the ranking under `experiments/` instead, reusing the existing priority code without copying it, and say so in the report.

Replay: exactly the setting of `experiments/decision_chain_executable_rankings.py` / `results/decision_chain_executable_rankings` (200 inventories, same seed, 15% allowance, KEV-listed prefix as archived, dated, terminal and oracle matchers, dated scores, 6,261 addressable pairs). Reproduction check before reading the new arm: the archived EPSS, Newest-first and CVSS rows are reproduced exactly; stop if not.

Report for the new arms and, beside them, EPSS, Newest-first and CVSS: median coverage under each matcher, pooled coverage, the median paired field-timing effect (terminal minus dated) with its interval as in the archived table; paired contrasts `EPSS-cohort − EPSS`, `EPSS-cohort − Newest-first`, `EPSS-cohort − CVSS` under the dated matcher as within-inventory median with sign counts and as pooled difference with the two-stage inventory and publication-week bootstrap (10,000 draws, seed 20261123, as in `experiments/decision_chain_llm_pooled.py`); the same contrasts restricted to pairs whose CVE was listed within 7 days of publication. Unit tests: no score, ties, the week boundary, and that existing priorities are unchanged.

## B3. Where the model's extra publication-day matches go

From the replay's own admission records behind `results/decision_chain_llm_v1` and `results/decision_chain_llm_pooled_v1` (Qwen3.8, 15% budget, 6,261 addressable pairs) — not from the recovery experiment's per-CVE predictions — count:
1. pairs the dated rules admit on the publication day (expected 2,654);
2. pairs the union of rules and model admits on the publication day (expected 3,318);
3. model-only publication-day admissions (expected 664); of these, pairs the rules alone admit later but before KEV listing (expected 322); net added timely admissions (expected 342, which must equal 2,730 − 2,388, the archived fall in matching misses);
4. under Two-tier and under CVSS: of the net added timely admissions, how many receive a ticket before listing (expected 32 and 91); pairs the rules already admitted in time that become covered (expected 4 and 18); previously covered pairs that lose their ticket (expected 49 and 55); net change in covered pairs (expected −13 and +54).
Report observed against expected. Where they differ, the replay records are authoritative; explain the difference. Also state the baseline uncovered pairs split into matching misses and ranking-or-capacity misses under Two-tier (expected 2,730 and 2,828). Write the counts to `admission_flow.csv`.

Then add `plot_admission_flow` to `experiments/revision_figures.py`, reading that CSV: a double-column figure (7.1 in wide), one row per ranking (Two-tier, CVSS). Left to right as horizontal segmented bars: 664 split into 322 (rules admit later, before listing) and 342 (added timely admissions); the 342 split into ticketed before listing (32 or 91) and not ticketed (310 or 251); to the right two small bars for other newly covered pairs (4 or 18) and displaced pairs (49 or 55) with the net change written beside them. Match the style of `plot_chain` in the same module: same fonts, two colours plus grey, numbers written on the bars, no legend. Write `fig_admission_flow.pdf` into the output directory only.

## B4. Model versus the first retrieved candidate

With `experiments.stage3_paired_evaluation.contrast_row` (10,000 paired bootstrap draws, the module's seed), compute model selection minus first retrieved candidate (`candidate-top1`) for the share of CVEs matched and for product precision on: the 720 KEV CVEs of 2023–2026; the 9,675 CVEs published after the model's release day (`experiments/stage3_strict_post_release.py`); the KEV CVEs among those. Expected (to be checked, not assumed): +6.4 [4.0, 8.8] and +12.0 [8.1, 15.8]; +1.2 [0.6, 1.8] and +0.3 [−0.6, 1.1]; +12.5 [3.6, 21.4] and +0.4 [−12.5, 13.8], with 56 KEV CVEs in the last group. Report observed against expected.

## B5. Dispersion of single-date threshold recall by simulation

Input `results/review_figures_v4/fig_epss_dates.csv` (43 decision dates; positives n_i, captured k_i). Statistic: Pearson chi-square of the 43×2 table against the pooled rate. Reference distribution: for each date draw Binomial(n_i, pooled rate), 100,000 draws, `numpy.random.default_rng(20261219)`; p = (1 + number of simulated statistics ≥ observed) / (1 + draws). Three versions, each with its own pooled rate: all 43 dates; the 22 dates with at least 10 positives; all dates after dropping, from each pair of consecutive dates whose 30-day outcome windows overlap, the earlier date (report which dates are dropped and why; if no windows overlap, say so). Report n dates, pooled rate, statistic, simulated p, and the range of per-date shares.

## Tests and report

Run `.venv/bin/python -m unittest discover -s tests` before and after; save both logs. `results/revision_batch3_v1/REPORT.md`: one section per part, the tables above, input SHA-256 values, runtimes. Report back: the C1 table and contrasts with the reproduction check, whether `ranking.py` was edited or not and why, B3 observed against expected, B4 observed against expected, B5's three rows, test counts, and anything not done as specified.
