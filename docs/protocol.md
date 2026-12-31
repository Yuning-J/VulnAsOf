# Point-in-time replay protocol

**Status: frozen on 2026-11-22 (UTC) for the rule-based policies of the first cohort.** The freeze record is [freeze-record.json](freeze-record.json). Methods outside this freeze are fixed in later freezes and evaluated on CVEs published after those.

## Questions

1. What could a defender see on each decision day, and how much does an evaluation that reads a later snapshot of the data overstate a ranking policy?
2. Which public signals identify later-exploited CVEs early enough to matter when remediation capacity is limited, and does a rule fixed on earlier data hold on later data?

The study's third question, the value of anticipating an adversary's response, belongs to the simulation line. That line reads decision-time signals through [the signal interface](signal-interface.md).

## Inputs

| Source | Content used | Dated by |
| --- | --- | --- |
| NVD CVE records and change history (cvehistory 2.0) | Publication day, CVSS vectors per scorer, description text, CWE | Event `created` timestamp |
| FIRST EPSS daily files | Score and model version per CVE | File date |
| CISA KEV catalogue | Listing day | `dateAdded` |
| CISA SSVC decision points (Vulnrichment) | Exploitation, automatable, technical impact | Assessment timestamp |
| inthewild.db, Project Zero in-the-wild sheet | Earliest public exploitation report, for the label sensitivity analysis only | Report date, `Date Patched` |

Each retrieved file is listed in `provenance.tsv` with its URL, retrieval time, SHA-256 and size. The repository holds the fetch scripts. The retrieved files stay outside version control.

## Time semantics

- Days are UTC calendar days. There is one decision per day, taken at day close. A policy deciding on day *t* sees every record dated on or before *t* and nothing later.
- A CVE enters the backlog on its NVD publication day.
- **CVSS as of day *t*** is rebuilt by undoing change-history events backwards from the snapshot, separately for NIST, the CNA and CISA-ADP. *CVSS-any* is the highest of the scores available on day *t*. Base scores are computed from vectors with the `cvss` package (version 3.6), which reproduces all 647,458 vector and score pairs in the snapshot.
- **EPSS on day *t*** is the score in the file dated *t*. Nine days have no upstream file (2021-04-22 to 2021-04-26, 2021-06-07, 2021-06-18, 2022-07-14, 2024-12-01); those days reuse the latest earlier file.
- **KEV membership on day *t*** means `dateAdded` is on or before *t*.
- A CVE with no score for a signal ranks last under that signal. Ties are broken by newer publication day, then by CVE identifier.

Two limits of the reconstruction are reported with every CVSS result. NVD records `New CVE Received` events only from 2023-11-07, so a CNA score on an older CVE with no later change event is taken as present from publication; this applies to 35–49% of the 2021–2023 publication cohorts. When an event cannot be undone, that CVE's scores are treated as unknown before the day of the failing event.

## Replay

- **Universe.** The primary universe is every CVE published inside the replay window. A CVE that was public and is rejected later belongs to the backlog from its publication day and leaves it before the day-close decision on its rejection day; a CVE rejected when it was received never enters. The window ends on the last UTC day that closed before the snapshot was generated, so that every CVE published inside it is in the snapshot. For the retrospective replay that day is 2026-10-26. A variant that also starts with all earlier CVEs in the backlog is reported separately.
- **Capacity.** On day *t* the defender remediates *K_t* = round(*c* × mean daily arrivals over the previous 28 days). The 28 days end the day before *t*, days before the replay window count as zero arrivals, and halves round to the even integer. The primary setting is *c* = 0.15. Jacobs et al. (IEEE EuroS&P Workshops 2023) compare strategies at an effort of about 15% of published CVEs, citing a median monthly remediation rate of 15.5% of open vulnerabilities across companies (Cyentia and Kenna Security, 2022). Here the denominator is the flow of new CVEs, so 15% is a setting with a published precedent and not a measured capacity. The grid *c* ∈ {0.02, 0.05, 0.1, 0.15, 0.2, 0.3, 0.5} is reported as a coverage–capacity frontier; *c* = 0.2 is the setting of the verified exploratory results. A fixed daily capacity, floor(*c* × universe size / number of days), is a sensitivity analysis. The variant with earlier CVEs in the backlog uses the same inflow-relative capacity as the primary universe.
- **Remediation.** Each CVE costs one unit, takes effect the same day and is permanent. Unused capacity is not carried over.
- **Policy: KEV-first everywhere.** Every compared policy first remediates eligible backlog CVEs already listed in KEV at day close. This common prefix orders CVEs by the original two-tier ranking. Each policy fills the remaining capacity using its own ranking. Random samples only the remaining, unlisted backlog. Fixed quotas apply to seats left after the KEV prefix, rounded down.

## Policies

| Group | Policies |
| --- | --- |
| Reference | Random (20 seeds), FIFO, Newest-first, and the Oracle as the upper bound: labelled backlog CVEs first, by earliest label day and then EPSS, followed by unlabelled CVEs by EPSS |
| Single signal | EPSS, LEV, SSVC points (exploitation, then automatable, then technical impact), CVSS as of *t* from NIST, from the CNA, from CISA-ADP, and CVSS-any |
| SSVC-then-EPSS | SSVC points, with EPSS deciding between CVEs that have equal points |
| Snapshot variants | The three CVSS rankings computed from snapshot scores. They measure the snapshot bias and are not candidate policies |
| Common prefix | Every compared policy is KEV-first, including Random, snapshot references and the fixed-quota frontier |
| Two-tier rule | CVEs with CVSS-any ≥ 9.0 and age ≤ 3 days first, higher CVSS-any ahead within that tier, then EPSS. Both parameters were chosen on development data and recorded on 2026-11-20 before the holdout run |
| Fixed at the second freeze | Allocation algorithms evaluated under "Allocation algorithms" below, a learned ranker over decision-time signals, the same ranker with text features from the extraction stage, the two-tier rule with a predicted CVSS score where no scorer has published one, and adapted published methods |

## Outcomes

A labelled CVE is **addressable** when its label day is after its publication day.

- **Primary:** pre-emption coverage under the fixed 60-day follow-up, the share of addressable KEV-labelled CVEs remediated strictly before listing, at *c* = 0.15. A listing on day 60 is included; a listing on publication day is not addressable.
- **Diagnostic only:** exposure after listing, max(0, min(remediation day, follow-up end) − label day), averaged over labelled CVEs. Secondary descriptions include coverage by listing lag and the coverage–capacity frontier. Exposure is not tested in the first cohort.
- **Fixed follow-up:** in the prospective cohorts and the primary rule-based comparison, a CVE counts as labelled only if KEV lists it within 60 days of publication, and exposure is censored at day 60. Every CVE is then observed for the same length of time. Follow-up periods of 30 and 90 days are sensitivity analyses.
- **Label sensitivity:** the earliest public evidence day is the earliest of the KEV listing, a non-CISA exploitation report and the Project Zero patch date. It is evaluated on CVEs listed by 2024-12-30, the period the report archive covers.
- **Label coverage:** KEV records exploitation that CISA has recognised. Results are stated as coverage of recognised exploitation, and CVEs with a non-CISA exploitation report and no KEV listing are reported as a separate group.

## Published figures

Question 1 is answered inside this study by a paired contrast: the same CVEs, labels and capacity, ranked once with snapshot scores and once with the scores visible on the decision day. Coverage figures from published single-date evaluations, such as 90.4% for EPSS v3 at about 15% effort in Jacobs et al., are shown beside the replay figures to explain what each evaluation measures. They rest on different labels and horizons and are not subtracted from one another.

## Data periods

| Period | CVEs published | Role |
| --- | --- | --- |
| Development | 2021-04-14 to 2023-12-31 | Method selection and tuning. A model used from day *t* is fitted only on labels dated on or before *t* |
| Retrospective holdout | 2024-01-01 to 2026-10-26 | Examined in three exploratory rounds. It is an out-of-sample test for the two-tier rule, whose parameters were recorded before the holdout run. For any method designed later it is development data |
| Gap | 2026-10-28 to the day before the first freeze | An additional temporal test for methods fixed at the first freeze, on the condition stated below |
| Prospective cohort | From the first full UTC day after a freeze | Confirmatory. Evaluated once |

**Access log for the gap.** 2026-10-27 belongs to neither period: its signals were retrieved, and the snapshot holds only part of its publications. No EPSS file, NVD record or change-history page dated after 2026-10-27 has been retrieved. Label files retrieved on 2026-11-20 contain entries dated in the gap (26 KEV additions); no analysis has read them. The gap keeps its role only while this stays true.

## Prospective evaluation

- **Two freezes.** The first freeze fixes the pipeline, the rule-based policies, the primary capacity, the outcomes and the contrasts. The second fixes the learned ranker, the text-extraction model and the adapted published methods. Each cohort enrols CVEs from the first full UTC day after its freeze. On the second cohort the frozen rule-based policies are run again, so the new methods are compared with them on the same CVEs.
- **Follow-up.** Each CVE is followed for 60 days from its publication day. It counts toward the analysis once that period is complete, and it is labelled if KEV lists it within the period.
- **Primary replay: continuous backlog.** Run continuously from 2021-04-14 through the analysis day's UTC close, starting empty and admitting every CVE published in that span, with the rejection handling defined under Replay. Each policy carries its own backlog and remediation history throughout. Evaluate only CVEs published on or after the first enrolment day whose publication day + 60 is on or before the analysis day; earlier publications continue competing for capacity but are not evaluated. Capacity, KEV-first priority, policies, outcomes and the three contrasts are unchanged.
- **Sensitivity: 56-day warm-up.** Use the same release and dated signals, with fresh policy states and a replay start 56 days before the first enrolment day. Restrict its backlog and capacity arrivals to CVEs published on or after that start; earlier arrivals count as zero. Warm-up publications affect capacity and backlogs but not evaluation. Report the same descriptive table and the three point coverage differences beside the primary results, without bootstrap intervals, p values or hypothesis tests. The enrolment cohort, labels and follow-up are identical in both designs.
- **Analysis day.** Run on the first day with 50 addressable KEV-listed cohort CVEs with complete 60-day follow-up, no earlier than day 120 and no later than day 240. Day zero is the first enrolment day; day 120 is that date + 120 calendar days. At day 240 run on whatever has accrued. Count daily from day 120 using only publication days and KEV listing days, restricting listings to the counting day; neither NVD status nor any scores, descriptions, history or policy output enter the count. The exact command is:

  ```sh
  .venv/bin/python -m experiments.replay.count_enrolment \
    --freeze-day FREEZE_DAY --counting-day COUNTING_DAY \
    --feeds INPUT_DIRECTORY/nvd_feeds/RETRIEVAL_DAY \
    --kev INPUT_DIRECTORY/labels/known_exploited_vulnerabilities-RETRIEVAL_DAY.csv \
    --output COUNT_FILE.json
  ```

  Multiple counting dates may follow `--counting-day` to audit an archived cohort in one read. Prospective monitoring uses each day's own local archive.
- **Expected size.** Applied to 15 start dates in 2025–2026, this rule reached 50 CVEs before day 240 for 8 of them, between days 185 and 236. At day 240 the count ranged from 37 to 78 with a median of 51. Follow-up periods of 30 and 90 days gave medians of 46 and 44 at day 240.
- **Procedure.** At the analysis-day close, retrieve the inputs once and run the frozen commit once. A complete day requires a feed generated on the next UTC day: retrieval runs just after close, with `--latest-allowed-day RETRIEVAL_DAY` set to that next date. The replay still ends on the analysis day and excludes later KEV listings and dated signals. The input directory is the output of `experiments.replay.fetch_inputs`; paths below are relative to it. No retrieval occurs in the analysis command:

  ```sh
  .venv/bin/python -m experiments.replay.run_prospective \
    --freeze-record FREEZE_RECORD.json --protocol docs/experiments/replay/protocol.md \
    --analysis-day ANALYSIS_DAY --input-directory INPUT_DIRECTORY \
    --feeds nvd_feeds/RETRIEVAL_DAY --history nvd_history --epss epss_daily \
    --kev labels/known_exploited_vulnerabilities-RETRIEVAL_DAY.csv \
    --provenance provenance.tsv --output NEW_ANALYSIS_DIRECTORY
  ```

  The command verifies the frozen commit, every replay source fingerprint, a clean committed replay tree, interpreter/package versions, parameters, policy/contrast lists and protocol digest. It builds one release from 2021-04-14 to the analysis day, verifies its manifest against those pins, and replays all frozen policies for both designs from that release. The `primary/` and `sensitivity/` directories each contain `contrasts.csv`, `descriptive.csv`, seed outcomes and schedules; only the primary contrast table has bootstrap intervals and p values. The output also records command runtime and peak resident memory in `measurements.json`. It refuses changed choices and existing output directories. The explicitly labelled `--historical-dry-run` permits fingerprinted uncommitted code and newer archived inputs for rehearsal only; it never denotes a confirmatory run. Analysis-day snapshot scores are the reconstructed scores at that day's close, including when rehearsing with a later archive.
- **Contrasts for the first cohort's primary continuous design,** with Holm adjustment across them:
  1. Snapshot bias: coverage of CVSS-NIST from analysis-day snapshot scores minus coverage from as-of scores.
  2. Two-tier rule minus EPSS, coverage.
  3. Two-tier rule minus CVSS-any as of *t*, coverage.

  Random (mean of 20 seeds), FIFO, Newest-first, LEV, both SSVC rankings, CVSS per scorer, snapshot references and the fixed-quota frontier (0%, 10%, …, 100%) are descriptive, without additional tests. EPSS and the two-tier rule are also included in the descriptive table. Oracle is a retrospective upper bound, not a first-freeze policy.
- **Contrasts for the second cohort,** all on coverage: learned ranker minus two-tier rule; ranker with text features minus ranker without; two-tier rule with predicted CVSS scores minus two-tier rule.
- **Precision.** With 40 to 50 CVEs, the 95% interval on a paired coverage difference is roughly ±15 to ±17 percentage points. The prospective cohort can confirm large differences. Smaller ones are reported with their intervals and no claim.

## Allocation algorithms

Any new ranking or allocation method, including methods unrelated to the two-tier rule, is evaluated as follows. The two-tier rule is one rule-based baseline among the others and has no special role.

- **Walk-forward evaluation.** Each calendar year from 2022 to 2026 is an evaluation year. A method's structure, features and hyperparameters for evaluation year *Y* are chosen using only CVEs published before *Y* and labels dated before 1 January of *Y*. During year *Y* a method may update itself from labels as they become visible, never from later ones. Results are reported for each year and pooled over the five years.
- **Tiers available to an allocator.** Fresh CVEs with a visible CVSS-any of 9.0 or above; CVEs whose visible description states exploitation of that CVE, by a detector fixed before the evaluation; the remaining backlog ordered by EPSS. A method may also define its own ordering.
- **Baselines.** EPSS, CVSS-any as of *t*, the two-tier rule, adapted published scheduling methods, and the fixed-quota frontier: the same tiers with a constant cap on the share of daily capacity given to the first tier, for caps 0%, 10%, ..., 100%, one cap for all years. The frontier with the best cap chosen separately for each year in hindsight is reported as a reference that no method can be expected to reach.
- **Common KEV priority.** Each policy first uses the day's capacity on eligible CVEs already listed in KEV at day close. This prefix orders ties using the original two-tier ranking. The tested queue family uses the existing CVSS-any ≥9.0 and age ≤3 days prefix (higher CVSS-any first), then the EPSS ranking over the remaining tickets. The two-tier thresholds are shared benchmark inputs from the previous pilot. The 2022 and 2023 comparisons are conditional on that retrospective queue definition. The quota is a cap on first-tier seats *after* the KEV prefix, rounded down. Any unfilled seats go to the EPSS order. The queue family, ties, status, daily capacities and start states are identical for the quota experiments, including the hindsight references.
- **Yearly quota selection.** The walk-forward allocator selects a cap each January using the best pooled coverage among the 11 fixed-cap policies on all earlier CVEs with completed 60-day follow-up by 31 December. Ties favor the larger cap. It carries its own backlog forward and holds the selected cap for the year. All quota policies use the 100% cap with KEV priority during the common 2021 warm-up. The five evaluation cohorts are assigned by publication year. Decisions in the next year can affect a CVE's completed follow-up without changing its cohort. The last 2026 enrolment day is the last publication day with 60 complete days in the historical release.
- **Primary outcome and capacity.** Pre-listing coverage uses the 60-day follow-up and *c* = 0.15. Exposure is diagnostic. Ordinary follow-up and *c* = 0.2 are secondary.
- **Decision rule.** A method passes if its pooled coverage over the five evaluation years is at least 3 percentage points higher than the highest pooled coverage of any single fixed cap. The paired two-sided 95% publication-week bootstrap interval against that fixed cap must be entirely above zero. The method must also exceed the highest coverage of any fixed cap in at least three of the five individual years. Report a result that misses a criterion as negative for this comparison. Ties among fixed controls favor the larger cap.
- **Hindsight references.** First report the best result for each year among the 11 continuous fixed-cap schedules, with each schedule carrying its own backlog. This is a per-year reference assembled from fixed policies. Second, seek the maximum pooled number of pre-listing remediations from a single continuous schedule whose cap may change daily. Future KEV labels inform the choice among the 11 caps only. They do not change within-queue order, the already-listed KEV prefix, or any day's action set or budget. Report the yearly results of this same schedule, the gain over both fixed benchmarks, and the search certificate. If the exact optimum is unresolved, report the best feasible result and a proved upper bound. An upper bound below the 3-point improvement threshold rules out the quota family under these settings. A large upper bound alone is inconclusive.
- **Status of the evidence.** Every retrospective year has been examined during exploration, and the idea of adapting the allocation came from that examination. Retrospective results select methods; confirmation comes from the prospective cohorts.

## Statistics

- The unit is the labelled CVE, paired across policies.
- First-cohort primary continuous-design intervals use the paired publication-week bootstrap (Monday–Sunday UTC, 10,000 draws), with the seed recorded in the freeze record. Report percentile 95% intervals, centered two-sided bootstrap p values and Holm-adjusted p values across exactly the three coverage contrasts. A CVE-level bootstrap belongs to retrospective sensitivity analyses. If no addressable labels accrue by day 240, report undefined coverage and contrasts without a test.
- Random is the mean over 20 seeds.
- Every frozen policy is reported at the primary capacity, including differences that are not distinguishable from zero. Other capacities are retrospective descriptions.

## Text extraction stage

- **Model.** An open-weight model served on a local machine. Its identifier, weights digest, quantisation, serving software and stated training cutoff are recorded at the second freeze.
- **Input.** For each CVE, the description as it stood at the end of its publication day. No retrieval, no KEV text, and no CVE identifier, which would let a model look up a vector it has memorised.
- **Output.** The eight CVSS v3.1 base metrics. For each metric the model returns a value together with the passage of the description that supports it, or marks the metric unknown when the description does not support a value. A base score is computed with the `cvss` package only when all eight metrics have a value. Prompts, raw outputs and their digests are stored.
- **Decoding and repeatability.** Decoding is greedy (temperature 0). On the serving software used, replies are not bit-reproducible when requests are batched: two batched runs of one prompt over 2,000 descriptions differed in at least one metric for 7.5% of them and in whether the score reaches 9.0 for 1.2%, while accuracy against the NIST vectors moved by 0.3 points or less. The stored replies are the record. Development runs are batched, and their agreement between two runs is reported. The run on the second cohort sends one request at a time, which gave byte-identical replies in a 50-description check.
- **Prompt.** The prompt was revised on two development samples of 2,000 descriptions each, the second drawn after the first revision, and is fixed at the second freeze.
- **Use in the replay.** A predicted score stands in for CVSS-any only on days when no scorer has published a score for the CVE. Its value is measured on the replay outcomes, with and without the predicted scores.
- **Leakage control.** Confirmatory evidence for text features comes only from the second cohort, whose CVEs are published after the model weights were fixed. Retrospective results with text features are reported as development results, alongside a probe that asks the model directly whether each CVE was exploited.
- **Quality.** Three things are reported separately: the accuracy of each metric against the vector later assigned by NIST or the CNA, the share of metrics and of CVEs the model leaves unknown, and the change in the replay outcomes. Published comparators are the linear model of Elbaz et al. (ARES 2020) and CVSS-BERT (Shahid and Debar, ICMLA 2021). They read the same publication-day texts and are fitted only on CVEs published before the ones they are evaluated on, with the vectors known at that time.
- **Text snapshot bias.** On the same CVEs, each method is run once on the publication-day description and once on the snapshot description. The paired difference measures how much evaluating on snapshot text overstates it.

## Implementation and verification

- The pipeline separates data retrieval, as-of reconstruction, the replay engine, policies and evaluation. Policy code receives the decision view for day *t* and cannot import the label store; a test enforces this. `python -m unittest discover -s tests` runs the replay tests together with the simulator tests.
- The historical non-KEV-first pipeline reproduced the verified exploratory numbers under the exploratory settings. Reference values on the retrospective release at the primary capacity, for CVEs published from 2024-01-01 (409 addressable of 554 labelled): EPSS 24.21% coverage and 37.64 days exposure; two-tier rule 48.90% and 84.01 days.
- For each run, a second implementation written without reading the pipeline re-simulates at least two policies and compares the remediation day of every CVE.

## Retrospective release

The retrospective release (manifest SHA-256 `42f39b6f95ba74fc8c7978ba8ce8887c4de9fb5ed374b534600e4f8bce3c2dce`) is built in this repository from the NVD year and modified feeds retrieved on 2026-10-27, and its window ends on 2026-10-26. The builder gives the same publication day, CVSS vectors, description, CWEs and SSVC assessments as the external snapshot used in the exploratory rounds for all 396,229 CVEs that snapshot held.

The feeds hold 18,662 rejected CVEs. The change history shows that 1,465 were public before they were rejected; they are in the catalogue until their rejection day. 3,867 were rejected when they were received and stay out. 13,330 cannot be classified and also stay out: 9,089 have no dated rejection event and 4,238 have no evidence of an earlier public state, which the history cannot supply for records older than November 2023. The share of rejected CVEs that can be classified is therefore near complete from 2024 and low before.

Each correction was run separately for every policy and capacity. Ending the window one day earlier changed no coverage figure under ordinary follow-up and at most 0.57 points under the 60-day follow-up, where three labelled CVEs lose their completed follow-up. Restoring the rejected CVEs changed the pooled and holdout KEV coverage figures at *c* = 0.15 and 0.2 by at most 0.38 points.

## Before the first freeze

- Review the executable first-freeze specification, publication/KEV-only counter, cohort release window and the KEV-first policy and contrast tables in the historical dry-run report.
- Verify parameter/code refusal checks and the complete local test suite; review the exact package versions, seed choices and guarded retrieval commands.
- After review, fill the freeze record, commit the reviewed code and pin that commit. No freeze is made by the preparation task.

## Later work

- A sensitivity run admitting unclassified rejected CVEs as an upper bound on their exclusion.
- Live NVD retrieval on the future analysis date, subject to the existing date guard.
- The peer-reviewed methods to adapt, with each adaptation specified; see [published-method comparison design](../route-b-followup/published-comparisons.md). Check availability of historical Expected Exploitability scores (Suciu et al., USENIX Security 2022).
- The publication status of the 2025 text-to-CVSS studies before using them as numerical comparators, and the text-extraction work for the second freeze.
- A second EPSS archive for independent historical verification.

## Freeze record

The first freeze was made on 2026-11-22 (UTC). The first enrolment day is 2026-11-23. The record is [freeze-record.json](freeze-record.json), committed separately and pointing to the commit that holds this protocol and the analysis code. The analysis runs from a clean checkout of that commit. The record has these fields:

| Field | To record at freeze |
| --- | --- |
| Freeze day and time | UTC date and timestamp; first enrolment day is the next full UTC day |
| Code | Exact analysis commit and SHA-256 of every Python source under `replay/` and `experiments/replay/` |
| Environment | Interpreter implementation/version and package versions of `cvss`, `numpy`, `pandas` |
| Capacity | Fraction 0.15, previous 28-day inflow, half-even rounding, no carryover |
| Follow-up and windows | 60 days; primary continuous replay start 2021-04-14; sensitivity warm-up length 56 days, without tests; history first day 2021-04-01; explicit missing EPSS dates |
| Analysis rule | 50 addressable completed KEV CVEs; daily counts on days 120–240, day zero = first enrolment day, mandatory day-240 stop |
| Two-tier | Severity 9.0; age at most 3 days; common KEV prefix ordered by two-tier |
| Random | All 20 explicit seeds (proposed 20261122–20261141) |
| Bootstrap | 10,000 publication-week draws; proposed seed 20261122; percentile 95% interval and centered two-sided p value |
| Policies | Full list from `frozen_policies()`, including the 11 fixed quotas; every policy uses KEV-first |
| Contrasts | Exactly the three coverage contrasts above; Holm across the family |
| Sources | NVD year/modified feeds and cvehistory 2.0, FIRST EPSS daily files, CISA KEV; URLs and complete fetch commands with `--latest-allowed-day` |
| First enrolment day | First full UTC date after the freeze |
| Protocol | SHA-256 digest of this file |

The JSON template carries the executable values from `replay.prospective.freeze`; blank timestamp, commit, fingerprints, versions, first enrolment day and protocol digest remain to be filled. Updating a choice requires reviewing and changing the specification before freezing. Runtime parameter overrides are not accepted.
