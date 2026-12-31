# Results pack, second build, for the manuscript at commit e0b8780

Do not commit. No network, no model calls. Read-only on everything under `results/`,
`data/`, `paper/`, `paper_tdsc/`, `docs/`: this task only copies. Never move, delete,
rewrite or rebuild anything in `results/`. Leave `dist/paper_results_2026-12-24/` (the
first build, already described to a co-author) untouched. Write the new pack to
`dist/paper_results_2026-12-24_r2/` (new directory; stop if it exists). Code changes go
in `scripts/` and `tests/` only.

## Why a second build

The first build followed `results/tasks/TASK_paper_results_pack.md`, which stays the
specification except where this brief changes it. Since then the manuscript was
shortened and restructured: material moved from the main text to the appendices
(model-in-the-chain accounting, audit tiers, CWE visibility, unrecoverable states,
candidate improvement, sensitivity detail), Section 4.3 was merged away, Section 9 now
has four subsections, run-in paragraph labels were removed, the main text is 13 pages
in the TDSC copy and the arXiv copy (`paper/main.pdf`) has 21 pages. Section, figure,
table and page numbers in the first index are therefore stale, and
`scripts/paper_results_index.txt` (the hand-written descriptions the builder reads)
must be brought in line with the current `.tex` and `paper/main.pdf`.

## Changes to the specification

1. **Rebuild against the current manuscript.** Re-derive every figure, table and
   statement row from the current `.tex` source comments and the current PDF. Use the
   numbers a reader sees in `paper/main.pdf`. Remove rows whose statement no longer
   exists; add rows for new statements (CVE-level intervals, monthly post-release check,
   fixed-version check, the post-hoc two-point margin, and anything else new).
2. **Files with identifying strings are included in redacted form** instead of being
   withheld. The first build withheld 24 cited files because they contain a home-directory
   path or an email address (listed in its INDEX.md under "Privacy scan"). For the pack
   copy only, replace each home-directory prefix (`/Users/<name>`, `/home/<name>`) with
   `<HOME>` and each email address with `<EMAIL>`, leaving everything else byte-for-byte.
   The source files under `results/` and `experiments/` are not modified. In
   `MANIFEST.tsv` add a column saying whether the packed copy is redacted, and give the
   SHA-256 of the source file as well as of the packed copy. After redaction, rescan the
   whole pack: no home path, email address, API key or token may remain; anything that
   still matches is withheld and listed. A file where a key or token pattern matches is
   never redacted and included; it is withheld.
3. **`results/vulrg`.** Source comments in `paper/sections/published.tex` and
   `background.tex` cite `results/vulrg` and `results/vulrg/REPORT.md`, which do not
   exist. Search the repository (other `results/` directories, `git log --all` for the
   path, `experiments/vulrg*`, `docs/`) for where the cited numbers (29.1%, 47.9%, 23.0%,
   44.4%, 16.9%, and the yearly availability 6.7, 5.6, 16.0, 14.5, 23.9, 19.4%) are
   recorded. Report what you find in the index: the actual path if the report exists
   elsewhere, or "not found on disk" with the places searched. Include the file if found.
   Do not edit the `.tex` comments.
4. **Spot checks.** Redo the 15 checks on the new pack and add five more on statements
   that are new or moved: the CVE-level interval [40.2, 62.5], the monthly post-release
   values (+1.3, +4.6, +0.9), the fixed-version overstatement (50.6 to 42.8), the pooled
   interval [-1.03, +0.51], and one number from the audit-tier table now in Appendix C.
   Report every mismatch plainly; change neither the paper nor the results.
5. **A short "what changed since the first build" section** at the top of INDEX.md:
   files added, files removed, rows renumbered, so the co-author can discard the first
   pack.

Everything else (what goes in, the 20 MB limit, the exclusion of raw arrays, transcripts
and fetched pages, original relative paths, `INDEX.md` sections, `INDEX.csv`,
`MANIFEST.tsv`, the builder script with unit tests, repository style) is as in the first
brief. Extend `scripts/build_paper_results_pack.py` and its tests for the redaction and
the new manifest columns; the output directory must be a parameter. The full suite
(`.venv/bin/python -m unittest discover -s tests`, 700 tests now) must still pass.

Finish by printing the pack's size, file count, the redacted-file list, anything still
withheld or missing, the `results/vulrg` finding and the spot-check table. Do not ask
questions; record open choices in the index.
