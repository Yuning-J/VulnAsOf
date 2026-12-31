# Dynamic allocation pilot results

The existing KEV-first two-tier baseline dominates the dynamic allocator on this historical cohort. It preempts the same 125 CVEs and reduces mean post-listing exposure from 15.15 days to 0.00 days. This supplementary comparison was added after the frozen pilot, which also missed its original success threshold.

The [pilot criteria](allocation-pilot.md) were committed in `5ad5a73` before tuning. At 15% capacity, all six development settings matched the original policy's coverage of 48/129. The selected setting kept at least 50% of daily capacity for the CVSS prefix when enough eligible tickets were available and used a zero displacement penalty. It had the lowest development exposure, 18.45 days against the original rule's 18.64 days. The tuning record was saved before the later-period replay and binds the result to the protocol, inputs and implementation.

## Later-period outcomes

The evaluated publication cohort runs from 2024-01-01 to 2026-08-27, the last date with 60 complete days in the release ending 2026-10-26. There were 372 KEV-listed CVEs in the follow-up interval, including 261 with an opportunity to remediate before listing. The evaluator excludes 15 listings dated before publication. A previous exploratory exposure calculation included those CVEs and yielded 17.51 days for the original rule. The frozen outcome uses the shared replay evaluator and gives 17.11 days on exactly the same original schedule.

| Allocation | Pre-listing coverage | Exposure after listing |
| --- | ---: | ---: |
| Fixed 0% | 44/261 (16.86%) | 11.00 days |
| Fixed 10% | 71/261 (27.20%) | 10.35 days |
| Fixed 20% | 88/261 (33.72%) | 10.52 days |
| Fixed 30% | 95/261 (36.40%) | 11.22 days |
| Fixed 40% | 107/261 (41.00%) | 11.59 days |
| Fixed 50% | 113/261 (43.30%) | 12.42 days |
| Fixed 60% | 115/261 (44.06%) | 12.71 days |
| Fixed 70% | 119/261 (45.59%) | 13.42 days |
| Fixed 80% | 121/261 (46.36%) | 14.27 days |
| Fixed 90% | 123/261 (47.13%) | 14.74 days |
| Original two-tier (fixed 100%) | 125/261 (47.89%) | 17.11 days |
| Dynamic allocation | 125/261 (47.89%) | 15.15 days |
| KEV-first two-tier (supplementary baseline) | 125/261 (47.89%) | 0.00 days |

The original fixed-quota frontier compared variants of the two-tier rule. Against the original two-tier rule, dynamic allocation cut mean exposure by 1.96 days (11.45%). The paired publication-week bootstrap gave a one-sided 95% lower bound of 1.23 days saved. The coverage difference and its lower bound were both zero. The allocator missed the prespecified minimum reduction of 20% and therefore did not pass the pilot. A 20% reduction at the original coverage would require exposure at or below 13.69 days.

## Supplementary KEV-first comparison

The replay protocol already specified a KEV-first two-tier baseline. The supplementary run uses the same verified release, cohort, and daily capacity ledger as the pilot. It puts CVEs listed by the decision-day close ahead of the remaining two-tier queue. The baseline consumes the same daily capacity for all its repairs. The original two-tier control was rerun through the same replay engine and matched the archived remediation day for every CVE.

The two policies preempted the same 125 CVEs. The other 247 labelled CVEs were all remediated on their listing day by the KEV-first policy. An independent recomputation from the archived KEV-first schedule gave the same counts and exposure. This zero reflects the daily resolution, same-day remediation, and available capacity in this replay. The direct priority override achieves the lower exposure at the same coverage. The trade-off observed in the initial fixed-quota sweep therefore describes that restricted set of policies.

If every policy takes the KEV-first prefix, any slots still available go to unlisted CVEs. The pilot allocator changes its quota only when a change can remediate more listed CVEs, so it uses the original two-tier order for those remaining slots. A subsequent comparison of allocation methods should measure what each method does with that capacity before listing.

An independent check verified capacity, known-KEV selections, status and remediation dates for all 12 schedules and recalculated both outcomes. All 397,612 original-policy remediation dates matched the previously archived implementation. The branch passed 332 tests.

## KEV-first walk-forward comparison, 2022–2026

The [coverage-only criteria](protocol.md#allocation-algorithms) were committed in `aff2411` before running any candidate. All quota policies used the same dated KEV prefix, the same 15% capacity ledger, the same CVSS and EPSS queues, and the same 2021 warm-up. The existing 9.0 and three-day thresholds were shared benchmark inputs. The two earliest test years are retrospective conditional on that queue definition. For each year, the walk-forward policy used only earlier CVEs with 60 days of completed follow-up at the year boundary to select its quota, then carried its own queue forward. The 2026 cohort ends on August 27.

| Publication year | Addressable | Walk-forward cap and hits | Pooled-best fixed cap (100%) | Yearly hindsight cap and hits | Feasible daily hindsight | Daily hindsight upper bound |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2022 | 39 | 100% · 17 | 17 | 50% · 18 | 20 | 20 |
| 2023 | 68 | 50% · 20 | 21 | 100% · 21 | 22 | 22 |
| 2024 | 69 | 100% · 32 | 32 | 100% · 32 | 32 | 32 |
| 2025 | 102 | 100% · 44 | 44 | 100% · 44 | 46 | 48 |
| 2026 | 90 | 100% · 49 | 49 | 100% · 49 | 55 | 56 |
| Pooled | 368 | 162 (44.02%) | 163 (44.29%) | 164 (44.57%) | 175 (47.55%) | 178 (48.37%) |

The pooled fixed-cap counts for caps 0%, 10%, ..., 100% were 68, 100, 120, 127, 142, 151, 148, 153, 159, 161 and 163. Yearly hindsight chose the best trajectory for each cohort from those eleven continuous fixed-cap replays. A replay stitching the winning caps by decision year also scored 164, with the same yearly counts. The walk-forward policy scored −0.27 percentage points against the pooled-best fixed cap (paired 95% publication-week interval [−0.86, 0.00]) and exceeded the annual fixed-cap frontier in zero of five years. It missed all three prespecified criteria.

The daily hindsight search scored 175 with one continuous, feasible schedule. The search can change the cap over time and uses future KEV dates to score the available cap actions. Every action uses the published queues and consumes the ordinary daily budget. For the upper bound, a forward pass marks the earliest possible repair of each CVE under optimistic backlog removal. Selection is monotone when competing jobs are removed at a fixed cap. Each possible target was therefore tested in its most favorable queue compatible with this reachability bound. An integer optimization chose at most one cap per day in this relaxation and credited each target at most once. It certified 178 as an upper bound on the full problem. The yearly upper-bound column counts optimistic reachability by cohort. The feasible and upper solutions differ by three CVEs, so the exact daily optimum is unresolved.

The possible hindsight gain is 12–15 CVEs (+3.26 to +4.08 percentage points) over the strongest pooled fixed cap and 11–14 CVEs (+2.99 to +3.80 points) over the yearly hindsight reference. Six of the eleven feasible additional hits over the yearly reference are in 2026. The constrained hindsight comparison establishes limited headroom with future labels. The walk-forward result provides no evidence that yearly quota tuning can use it. This result supports deprioritizing quota tuning in these queues as a candidate headline method and leaves methods with new decision-time signals outside the bound.

An independent unpruned replay reproduced all 397,612 per-CVE remediation dates for the 0% and 100% fixed controls, the walk-forward policy and the feasible daily hindsight schedule. All 335 tests passed, including an exhaustive small-instance check of the shortlist and the bound against legal quota histories.

## Reproduction

Set `APTA_REPLAY_RELEASE` to the restored release path. Run from the planning branch with unused tuning and evaluation paths.

```sh
mkdir -p apt3_simulation_results/allocation-pilot
python -m experiments.replay.evaluate_allocation tune \
  --release "$APTA_REPLAY_RELEASE" \
  --release-sha256 42f39b6f95ba74fc8c7978ba8ce8887c4de9fb5ed374b534600e4f8bce3c2dce \
  --tuning apt3_simulation_results/allocation-pilot/tuning.json
python -m experiments.replay.evaluate_allocation evaluate \
  --release "$APTA_REPLAY_RELEASE" \
  --release-sha256 42f39b6f95ba74fc8c7978ba8ce8887c4de9fb5ed374b534600e4f8bce3c2dce \
  --tuning apt3_simulation_results/allocation-pilot/tuning.json \
  --output apt3_simulation_results/allocation-pilot/evaluation
python -m experiments.replay.evaluate_allocation_kev_first \
  --release "$APTA_REPLAY_RELEASE" \
  --release-sha256 42f39b6f95ba74fc8c7978ba8ce8887c4de9fb5ed374b534600e4f8bce3c2dce \
  --evaluation apt3_simulation_results/allocation-pilot/evaluation \
  --output apt3_simulation_results/allocation-pilot/kev-first.json
```

The tuning record SHA-256 is `f0458619ed9a87863b51d5af194b8f3c3678e4e90a6e61c384c0752bcdb2d3f2`. The evaluation directory contains `summary.json` and `schedules.npz` with the individual remediation days and capacity ledger.

For the walk-forward study and daily hindsight search, using new output paths:

```sh
python -m experiments.replay.evaluate_quota_walk_forward \
  --release "$APTA_REPLAY_RELEASE" \
  --release-sha256 42f39b6f95ba74fc8c7978ba8ce8887c4de9fb5ed374b534600e4f8bce3c2dce \
  --output apt3_simulation_results/allocation-walk-forward
python -m experiments.replay.evaluate_quota_oracle \
  --release "$APTA_REPLAY_RELEASE" \
  --release-sha256 42f39b6f95ba74fc8c7978ba8ce8887c4de9fb5ed374b534600e4f8bce3c2dce \
  --walk-forward apt3_simulation_results/allocation-walk-forward \
  --output apt3_simulation_results/allocation-walk-forward/oracle-final
```

The walk-forward summary SHA-256 is `d40751dc02b0fa5a90ef1fd0a12e2e299422ca99cbb1aa0b44d2f01d49dea5d0`. The hindsight summary SHA-256 is `a4099fd490678a4394656f54e3cba8576f52e7afe308aed0d9eeaa2748fc38f7`. The hindsight NPZ holds the feasible daily caps and catalogue-aligned remediation dates.
