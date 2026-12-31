# Results pack for a co-author's review of the paper

Do not commit. No network, no model calls. Read-only on everything under `results/`,
`data/`, `paper/`, `paper_tdsc/`, `docs/`: this task only **copies** files. Never move,
delete, rewrite or rebuild anything in `results/` (several directories are hash-locked
releases). Write only under `dist/paper_results_2026-12-24/` (new directory; stop if it
exists) and, for the code, `scripts/` and `tests/`.

## Goal

`results/` holds 65 GB in 48 directories, most of it raw arrays and intermediate runs. A
co-author must check every number, table and figure of the paper against the file it came
from. Build one self-contained folder, small enough to send (target under 100 MB, hard
limit 300 MB), holding only the files the paper's results rest on, with an index from
each paper item to its file.

## Source of truth

The manuscript is `paper/` (arXiv copy; `paper_tdsc/` has the same results). Its `.tex`
files carry `% Source:` / `% Sources:` comments naming the `results/...` path behind each
statement (about 69 distinct paths in 43 directories). Figures are `paper/figures/*.pdf`,
built from CSV files under `results/` (for example `results/review_figures_v4/`,
`results/revision_diagnostics_v1/event_series.csv`, the admission-flow CSV under
`results/revision_batch3_v1/`); find each figure's data file from the script that draws it
in `experiments/` and from the source comments. The compiled `paper/main.pdf` gives the
figure, table and section numbers a reader sees; use those numbers in the index.

## What goes in

For every figure, table, and source comment in the main text and appendices:

- the cited file itself when the comment names a file;
- when it names a directory: its `REPORT.md`, and its summary-level CSV/JSON files (the
  files a reader needs to find the number), not raw per-record dumps;
- for each figure, the CSV that the plotted values come from.

Leave out: any single file over 20 MB (list it in the index as "not included, size, path
in the repository"); raw arrays (`.npz`, `.npy`), databases, model transcripts and reply
archives, fetched web pages, logs; anything not cited by the paper. Also leave out any
file containing an email address, an API key or token, or a path under a home directory
that reveals a user name: scan the copied text files for these and report what was
dropped or found. Do not edit file contents to fix this; drop the file and list it.

Keep the original relative paths under the pack (`results/<dir>/<file>`), so a source
comment in the `.tex` can be followed directly.

## Index

`dist/paper_results_2026-12-24/INDEX.md`, written for a co-author who has the PDF open
and has not seen the repository:

1. A short how-to-use paragraph.
2. **Figures**: one row per figure (number as in the PDF, one-line description, data file,
   script that draws it).
3. **Tables**: one row per table (number, caption start, source file(s)).
4. **Statements by section**: per section in reading order, the source comments with the
   sentence they follow shortened to a few words plus its key number, and the file. Mark
   statements labelled exploratory or post-hoc in the paper.
5. **Cited but not included**: path, size, reason.
6. **Cited but missing on disk**: any path a source comment names that does not exist.
   Do not guess a replacement; list it.

Also write `MANIFEST.tsv` (relative path, bytes, SHA-256) for every file in the pack, and
`INDEX.csv` with the same rows as sections 2 to 4 (item type, number or section, short
description, file, exploratory flag).

## Spot check

For 15 numbers spread over the abstract, the main tables and the appendix (include 52.4,
51.1, 3.1, 21.8, and at least one number per figure), open the packed file and confirm
the number is there. Record each check in the index (number, where in the paper, file,
field or line, match / mismatch). Report every mismatch plainly; do not alter the paper or
the results.

## Code

A small tested script `scripts/build_paper_results_pack.py` that rebuilds the pack from
the source comments (parsing, the size and exclusion rules, the manifest); the
human-readable descriptions in the index may be written by hand in a data file the script
reads. Unit tests on synthetic `.tex` and result trees. Repository style: explicit loops,
descriptive names, no nested functions, imports at the top. The full suite
(`.venv/bin/python -m unittest discover -s tests`, 691 tests) must still pass.

Finish by printing the pack's size, file count, the three "not included / missing" lists
and the spot-check table. Do not ask questions; record open choices in the index.
