# Version-filtered replay check (exploratory, held for a revision)

Do not commit. No network, no model calls. Code under `experiments/`, tests under
`tests/`, outputs only under `results/version_filter_check_v1/`. Do not modify or
rebuild `results/stage1b/release`, `results/preferences`, `data/preferences`,
`results/exploit_code/release`, `docs/freeze-record.json`, `docs/protocol.md` or
`vulnasof/policies/ranking.py`. Read nothing dated after 26 October 2026. Do not touch
the untracked `output/` and `docs/review_*` directories or anything under `paper*/`.

## Question

The primary replay treats a CVE as affecting an inventory when a final vulnerable NVD
triple (part, vendor, product) is in it, ignoring versions. A reviewer will ask what
happens when each product runs one fixed version. This check measures that on a small
subset. It is exploratory and was specified after the main results were seen.

## First step: feasibility

Find out whether the repository holds, for each final vulnerable NVD configuration
match, the version or version range (exact version in the CPE, or
`versionStartIncluding` / `versionStartExcluding` / `versionEndIncluding` /
`versionEndExcluding`). Look in the product-truth release the decision chain reads and
in the raw NVD inputs it was built from (see the project's data-input notes and
`experiments/decision_chain_inputs.py`). If version ranges are not recoverable offline,
stop and report exactly what is missing and where it would have to come from. Do not
approximate.

## Design (fixed here, before any number is computed)

- Inventories: the first 20 inventories of the primary replay, in the primary replay's
  own order. No selection on outcomes.
- Fixed version per product: the highest version of that product present in the CPE
  dictionary as of 31 December 2023, using the repository's existing dated dictionary
  if there is one. Compare versions with one documented, deterministic rule; when a
  product has no dictionary version by that day, or its versions cannot be ordered by
  the rule, the product keeps the unfiltered behaviour and is counted as "version
  unknown". Report how many products fall in each case.
- A CVE affects a product under the filter when at least one of its final vulnerable
  configuration matches for that product admits the fixed version (a match with no
  version restriction admits every version). Ignore Boolean AND-with-platform
  applicability, as the primary replay does, and say so.
- The filter applies to truth, hence to the queue of truly affected pairs, to A(d) and
  so to the ticket allowance, and to which KEV pairs count. Matchers, rankings, budget
  rate (15%), endpoint and everything else are exactly the primary replay's. Reuse the
  primary replay's code with the filtered truth passed in; do not reimplement it.
- One sensitivity variant only: the fixed version is the lowest dictionary version as
  of the same day (an organisation that never updates).

## Report (for the same 20 inventories, unfiltered next to filtered)

1. Queue size (truly affected pairs) and total ticket allowance, per inventory and
   pooled, with the ratio filtered / unfiltered.
2. Addressable KEV pairs (truly affected pairs whose CVE is KEV-listed after
   publication within the window), per inventory and pooled, with the ratio.
3. The overstatement of the EPSS-based policy (Two-tier) and of the CVSS ordering:
   median over the 20 inventories and pooled, unfiltered and filtered, with the
   paired difference per inventory. With 20 inventories give the range and the count
   of inventories where the filtered overstatement is positive; no bootstrap claims
   beyond that.
4. First confirm that the unfiltered numbers for these 20 inventories reproduce the
   primary replay's stored per-inventory outputs exactly. If they do not, stop and
   report the mismatch.

## Deliverables

- Tested code (unit tests for the version rule, range admission, the unknown-version
  fallback, and that unfiltered truth reproduces the primary inputs).
- `results/version_filter_check_v1/REPORT.md` with the tables above, the version
  rule, the counts of products by case, and every deviation from this brief.
- The full test suite (`.venv/bin/python -m unittest discover -s tests`, 649 tests
  now) must still pass.
- Follow the repository's existing style: explicit loops, descriptive names, no
  nested functions, imports at the top.

Do not ask questions; where this brief leaves a choice open, take the option closest
to the primary replay and record it in the report.
