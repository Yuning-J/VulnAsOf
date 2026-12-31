# CVE-level inference for the headline contrasts (exploratory, post-hoc)

Do not commit. No network, no model calls. Code under `experiments/`, tests under
`tests/`, outputs only under `results/cve_level_inference_v1/`. Do not modify or rebuild
`results/stage1b/release`, `results/preferences`, `data/preferences`,
`results/exploit_code/release`, `docs/freeze-record.json`, `docs/protocol.md` or
`vulnasof/policies/ranking.py`. Do not touch `paper*/`, `output/`, `docs/review_*` or
`results/exploitation_evidence_dates_v1/`. Do not rerun the replay: every number here is
computed from archived per-pair indicators.

## Question

The paper's intervals resample 200 inventories and publication weeks. The inventories
share 167 distinct addressable KEV CVEs (6,261 CVE-inventory pairs), so a reviewer asks
for inference at the CVE level. This check was specified after the main results were
seen and is labelled exploratory.

## Inputs

The archived per-pair indicators of the primary Two-tier replay at the 15% budget
(`results/decision_chain_executable_rankings/primary_indicators.csv.gz`, 37,566 rows =
6,261 pairs x 6 arms) and whatever archived per-pair indicators exist for the CVSS
ordering in the same directory. `experiments/revision_round4.py` and
`experiments/revision_round4_delay.py` already read and verify these files; reuse their
readers and their arm and contrast definitions rather than writing new ones.

## Estimands (fixed here, before any number is computed)

For the Two-tier primary design, and for the CVSS ordering if its per-pair indicators
are archived:

1. Total overstatement: oracle matcher with snapshot scores minus dated matcher with
   dated scores.
2. Gain from final product fields with dated scores (same matcher contrast as the paper's
   field-timing effect under dated scores).
3. Gain from final product fields with snapshot scores.
4. Their interaction (3 minus 2).

Each as (a) the median over the 200 inventories of the within-inventory difference in
coverage, exactly as the paper defines it, and (b) the pooled difference over pairs.
First confirm that (a) on the full data reproduces the archived medians (52.4, 3.1, 21.8,
19.0 for Two-tier). Stop and report if it does not.

## Procedures

- **CVE cluster bootstrap.** Resample the distinct addressable KEV CVEs with replacement
  (10,000 draws, seed 20261224); a drawn CVE brings all its pairs in every inventory,
  counted once per time it is drawn. Recompute each estimand per draw. An inventory left
  with no addressable pair in a draw is dropped from that draw's median; report how many
  draws drop at least one inventory. Report percentile 95% intervals and the share of
  draws in which the estimand is positive.
- **Leave one CVE out.** Remove each distinct CVE in turn and recompute every estimand.
  Report the minimum and maximum, the CVE that gives each, and for the pooled version the
  number of pairs that CVE contributes.
- **Concentration.** The number of pairs per CVE (minimum, median, maximum) and the share
  of all pairs held by the ten largest CVEs.

## Deliverables

- Tested code (unit tests on small synthetic indicators for the cluster bootstrap, the
  dropped-inventory rule, leave-one-out, and that the full-data estimands reproduce the
  archived values).
- `results/cve_level_inference_v1/REPORT.md` with one table per procedure, next to the
  paper's inventory-and-week intervals for comparison, and every deviation from this
  brief; CSV files behind each table.
- The full test suite (`.venv/bin/python -m unittest discover -s tests`, 680 tests now)
  must still pass.
- Repository style: explicit loops, descriptive names, no nested functions, imports at
  the top.

Do not ask questions; where this brief leaves a choice open, take the option closest to
the paper's existing definitions and record it in the report.
