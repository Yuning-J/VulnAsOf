# VulnAsOf

Point-in-time evaluation of vulnerability management. For any past day, VulnAsOf rebuilds what a defender could see about every CVE on that day — publication, CVSS per scorer, EPSS, KEV membership, SSVC, the description text, CWE, NVD CPE configurations and CNA/ADP affected products — from the NVD change history and the daily public feeds, and replays ranking rules under a daily remediation capacity. It then measures how far an evaluation that reads later data moves the conclusions.

The replay protocol is in [docs/protocol.md](docs/protocol.md).

## Layout

| Path | Content |
| --- | --- |
| `vulnasof/sources/` | Parsers for the NVD feeds and change history, EPSS files, the KEV catalogue, SSVC decision points, CVE Program records and exploitation reports |
| `vulnasof/asof/` | Reconstruction of CVSS, description, CWE and products as of each day by undoing change-history events |
| `vulnasof/signals/` | Signal releases: building, verifying and reading the decision view for a day |
| `vulnasof/labels/` | KEV and earliest-public-evidence label days, kept apart from the decision view |
| `vulnasof/engine/`, `vulnasof/policies/`, `vulnasof/reference/` | Daily replay under capacity, ranking rules that read only the decision view, and reference rankings that read later information on purpose |
| `vulnasof/evaluation/` | Coverage, exposure, fixed follow-up and paired bootstrap contrasts |
| `vulnasof/fetch/` | Retrieval with provenance and a guard against retrieving reserved periods |
| `vulnasof/prospective/` | Enrolment counting and the frozen prospective analysis |
| `vulnasof/extraction/` | Parsing of model replies for the text-extraction stage |
| `experiments/` | Command-line entry points |
| `tests/` | `python -m unittest discover -s tests` |

## Environment

```sh
uv venv .venv --python 3.12.13
uv pip install --python .venv/bin/python --require-hashes -r requirements.lock
.venv/bin/python -m unittest discover -s tests
```

## Reproducing the results

Every number in the paper comes from an entry point under `experiments/`, run as `python -m experiments.<name>` from the repository root. The steps run offline once the inputs are in place; only input retrieval and the two model annotators of the KEV product audit need a network, and only the local language-model runs need a GPU.

**Entry points overwrite their outputs.** Of the 126 entry points, 38 take no arguments: they start on invocation, `--help` included, and write to a fixed folder under `results/`, replacing files of the same name. Read the module docstring before running one, and copy any `results/` folder you want to keep.

### 1. Inputs

`experiments.fetch_inputs` retrieves the NVD feeds, the NVD change history, the daily EPSS files and the KEV catalogue. It refuses to request any day after `--latest-allowed-day`; the paper's window ends on 2026-10-26.

```sh
.venv/bin/python -m experiments.fetch_inputs --output inputs/raw \
  --start 2021-04-01 --end 2026-10-26 --latest-allowed-day 2026-10-26 \
  --sources nvd-feeds nvd-history epss kev
```

The entry points read raw inputs from `inputs/raw/` under the repository root (a directory or a link to one); `inputs/` is not tracked. Each input folder holds a `provenance.tsv` with the URL, retrieval time and SHA-256 of every file. The other sources are public and are placed in these folders by hand:

| Folder under `inputs/raw/` | Source |
| --- | --- |
| `cve_list_v5/` | Clone of the CVE Program's `cvelistV5` repository with its history |
| `cpe_dictionary/` | NVD CPE dictionary (`nvdcpe-2.0.tar.gz`) |
| `msrc_cvrf/` | Microsoft Security Response Center CVRF documents |
| `ghsa/` | GitHub Advisory Database archive |
| `debian_tracker/` | Debian security tracker export |
| `labels/` | inthewild.io database and the Project Zero in-the-wild list |

### 2. Releases

The reconstruction is built as a chain of releases. Each builder checks the manifest digest of its parent before reading it and writes a manifest that pins every file by SHA-256.

| Schema | Builder | Adds |
| --- | --- | --- |
| 4 | `build_release`, then `build_products` | Daily signals, labels and NVD product configurations |
| 5 | `build_affected_history` | Dated CNA and ADP affected products from the CVE List history |
| 6 | `build_evidence` | Dated exploitation evidence |
| 7 | `build_point_in_time_epss` | EPSS as published on each day, without carrying scores forward |
| 8 | `build_exploit_code` | First day of public exploit code |

### 3. Results

| Paper section | Entry points | Independent check |
| --- | --- | --- |
| Data: visibility, lag, CWE, unknown states | `affected_history_report`, `product_lag`, `cwe_availability`, `unknown_shares`, `reader_spot_check` | `independent_affected_check` |
| Data: exploitation evidence | `kev_prepublication_evidence`, `kev_prepublication_report_sources` | `independent_evidence_check` |
| Publication-day recovery | `stage3_paired_evaluation`, `stage3_strict_post_release`, `stage3_retrieval`, `stage3_paper_decomposition` | `independent_stage3_model_run_check`, `independent_stage3_retrieval_check` |
| Decision chain, 2×2 | `decision_chain`, `decision_chain_terminal` | `independent_decision_chain_check` |
| Day-executable rankings | `decision_chain_executable_rankings` | `independent_decision_chain_executable_check` |
| Replay design comparison | `cvss_two_tier_gate`, `cvss_two_tier_diagnostics` | `vulrg_verify` |
| Intervals and inventory families | `decision_chain_robustness`, `decision_chain_robustness_report`, `cve_level_inference` | `independent_decision_chain_robustness_check` |
| Model selection in the chain | `chain_llm_kit`, `decision_chain_llm`, `decision_chain_llm_pooled` | Counts compared with the archived replay outcomes |
| Product reference and KEV audit | `matching_truth`, `matching_truth_replay`, `kev_truth_audit`, `kev_truth_audit_score` | `independent_matching_truth_check` |
| Published evaluations | `stage4_reevaluation`, `stage4_koscinski_paired`, `vulrg_replay` | `independent_stage4_check`, `vulrg_verify` |

Appendix A of the paper lists the entry points of the exploratory analyses. The independent checks recompute headline numbers from saved outputs without importing the code that produced them. Bootstrap intervals use 10,000 draws with fixed seeds, recorded in each output folder. The briefs under `results/tasks/` are the written plans that fixed cohort, arms, budget and tests for the analyses that name them.

### 4. Prospective protocol

The protocol for the prospective cohort is [docs/protocol.md](docs/protocol.md). It was frozen on 2026-11-22 (UTC), and the cohort enrols CVEs from 2026-11-23. [docs/freeze-record.json](docs/freeze-record.json) holds the frozen commit, the SHA-256 of every source file, the package versions, the parameters and the digest of the protocol; [docs/freeze-environment.md](docs/freeze-environment.md) describes the environment. The record lists the sources under `replay/`, the name the `vulnasof` package had at the freeze. `experiments.run_prospective` refuses to run unless the checked-out commit and every source file match the record, so the prospective analysis runs from the frozen commit.
