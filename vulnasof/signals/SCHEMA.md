# Signal release schemas

A consumer pins `manifest.json` by SHA-256. The manifest records the inclusive
window as UTC Gregorian day ordinals (`date.toordinal()`), the provenance TSV
digest, and the SHA-256 of every release file. `SignalReader` verifies these
before reading signals. All NumPy files use non-object dtypes and are loaded
with `allow_pickle=False`.

Schema 2 includes English description and CWE change points. Readers accept
older releases for their defined signals. Text methods require schema 2.

Schema 3 builds the snapshot from local NVD JSON 2.0 year and modified feeds.
`manifest.snapshot.feeds` pins each compressed feed SHA-256, source URL,
retrieval timestamp and feed generation timestamp. The modified feed refreshes
the year collection; its UTC generation date determines `snapshot_day`, and
the previous UTC day is `last_complete_day`. Builds reject a replay horizon
after that day. The source provenance TSV digest is recorded separately from
the history/EPSS provenance digest. Both provenance layouts (stored-byte
`sha256`, or `file_sha256` plus expanded `payload_sha256`) are verified.

`snapshot_records.jsonl` contains only the snapshot fields consumed by the
release, in CVE order: publication timestamp, terminal status, CVSS metrics,
English descriptions, numeric CWE IDs and SSVC assessments. A modified-feed
record with the same or newer `lastModified` supersedes its year-feed record.
No external project's parser or normalized store is needed.

`rejections.npy` is a catalogue-aligned int32 array: zero for no terminal
rejection, otherwise the final rejected episode's first UTC day. A CVE proven
public before rejection is admitted; rejected-on-receipt and unclassified
records stay out. Complete rejection/unrejection cycles additionally appear
in `manifest.snapshot.rejection_pauses` as `[cve_id, rejected_day, resumed_day]`.
The inactive interval includes the rejection day and excludes the resumed day.
Repeated rejection notifications do not postpone an exit. The dated view and
fact methods exclude inactive CVEs before the day-close decision. Rejection
never assigns a remediation date; a remediation that happened earlier remains
recorded. All admitted publications, including later-rejected CVEs, count as
arrivals for inflow capacity. Terminally rejected CVEs have every label cleared
and contribute to no labelled outcome denominator.

The snapshot can be generated later than the replay horizon. History through
`snapshot_day` must still be undone before emitting points inside that horizon;
dropping later events would leak the terminal state into earlier decisions.
Origin-check trust boundaries remain anchored to the snapshot date. Daily
signal files stop at the requested replay end.

`catalog.npz` defines the stable CVE column order: `identifiers`, `published`,
`lexical` (lexical identifier rank), and `snapshot`. Snapshot scores are available
to reference policies through explicit arguments and never enter a decision view.
CVSS matrices have four columns: NIST, CNA, CISA-ADP, and their maximum. Scores
are integer tenths, with `-1` for unknown.

`cvss.npz` contains `columns`, `days`, and `scores`, sorted by day and then CVE
column. A point takes effect at day close and remains in effect until superseded.
Repeated points on a day retain their order; the last is authoritative.
`cvss_vectors.jsonl` contains `[column, effective_day, vectors]`; each vector is
`[scorer, version, normalized_vector]`, with scorer 0 = NIST, 1 = CNA, 2 = CISA-ADP.
An empty vector collection denotes unknown scores. `snapshot_vectors.jsonl` holds
the final vector multiset per CVE for audit. `cvss_trust.npz` records `trust_days`
and whether a `New CVE Received` event was available (`received`). Earlier scores
are hidden for the whole CVE when an undo or origin check fails. With no origin
event, residual vectors are assumed present at publication. These limits apply
to every CVSS result made with this release.

`epss.npy` (float32) and `lev.npy` (float64) are day-by-CVE matrices. Row zero is
the first replay day. In schema 7, EPSS is the score in the file for `day`, or
`-1` if the file omits the CVE. Each allowed whole-file gap uses the latest earlier
existing file in full, including its omissions. Partial upstream files are kept as
published. Each row of `epss_metadata.json` records the decision `day`, the file's
`source_day`, and its stated `model_version` (`not-stated` when absent upstream).

Each listed score opens an LEV window on its file date. The next existing file
closes the window, even if it omits the CVE. Missing-file days leave the window
open, and an omission opens no window. LEV is one minus the product of the
factors `1 - score * min(window_days, 30) / 30` for all closed windows and the
open window, if present. Closed windows exclude their closing day. An open
window includes the current day. A CVE omitted today retains its accumulated
LEV, and a CVE never listed has LEV `-1`. LEV is cumulative over public history,
while EPSS is a single-day score.

The schema-7 release derives from schema 6 and regenerates these three daily
files from `raw_sources.json`. Every other signal and label file is inherited
byte for byte. `manifest.point_in_time_epss` records the parent manifest digest
and the count of verified raw EPSS files used in the release window. The reader
serves the stored arrays directly. Archived releases through schema 6 carried
the last score for a CVE across omissions and closed LEV windows when the CVE
was next listed.

`ssvc.npy` stores `[column, assessed_day, points]`, sorted stably by assessment
day. Points are exploitation × 9 + automatable × 3 + technical impact, with
exploitation none/poc/active = 1/2/3, automatable no/yes = 1/2, impact partial/total
= 1/2. An absent component contributes zero. `ssvc_facts.jsonl` preserves the
individual decision points. `kev.npy` stores listing days, with zero for no
listing by the release horizon.

`SignalReader.view(day)` exposes published CVEs, current scores, current SSVC
points, visible KEV membership, the EPSS model version, and the dated exploit-code
signals when supplied by the release. Array positions in
the view are local; `columns` translates them to release columns. CVSS vectors
are available through `vector_facts(day)`. The view also decodes `exploitation`, `automatable`, and `technical_impact`
components from the SSVC points; an absent component is an empty string. Raw SSVC
component facts are preserved in the release; `ssvc_facts(day)` returns their
latest visible assessment timestamps and component values.

`descriptions.jsonl` stores `[column, effective_day, text]`. `cwes.jsonl` stores
`[column, effective_day, cwe_ids]`, with distinct lexically sorted numeric
`CWE-N` identifiers. NVD's `NVD-CWE-Other` and `NVD-CWE-noinfo` markers denote
no numeric assignment. Both files are ordered by catalogue column, then day,
with one authoritative state per day. Empty text or an empty list denotes
known absence; JSON `null` denotes conservative uncertainty. Tombstones replace
the previous value rather than carrying it forward.

Text facts are reconstructed backwards from the English (`lang=en`)
description and flattened CWE IDs in the snapshot. History `Description`
details apply to the English text; `Translation`, evaluator comments and CWE
exclusion/reason annotations do not change these signals. CWE source
memberships are inferred from their latest history operation, with an
unattributed membership for snapshot IDs not accounted for by history. This
allows distinct sources to share an ID without erasing each other's assignment
during undo. Source memberships are internal; the public fact is their union.
Text bytes are not trimmed, rewrapped or otherwise normalized.

Each signal has an independent conservative boundary: an unverifiable undo
makes its value unknown before that event's UTC day. Its state at that day's
close remains available. `text_trust.jsonl` stores
`[column, description_trust_day, cwe_trust_day, received]`, with zero for no
failing undo and `received` recording origin-event availability.
`text_reconstruction_failures.jsonl` stores
`[column, kind, created, change_id, detail_index, reason]` for each failed undo.
An absent origin event leaves residual values assumed present at publication;
history begins on 2021-04-01, so earlier publication-day values are assumptions
backed only by subsequent recorded changes, not independent observations.

`description_facts(day)` and `cwe_facts(day)` return dictionaries from visible
catalogue columns to `(effective_day, value)`, enforcing publication and release
window visibility. Calls may repeat or move backwards. Each file includes a
publication-day baseline even for CVEs predating the release window.
`publication_descriptions()` returns the publication-day-close English text
for every catalogue CVE, in catalogue order, including conservative `None` and
known-absence `''` values. This direct extraction API reads each CVE at its own
publication day; a defender acting on one decision day uses the dated methods.

`labels.npz` is read separately by evaluation. It contains KEV days; matched KEV
and earliest-public-evidence days for CVEs published within the window and listed
by the evidence archive horizon; all available evidence days and their sources;
and non-KEV public report days. Zero denotes no label. KEV is the source of KEV
labels. `raw_sources.json` pins the source files. Earliest evidence is the minimum
of KEV, non-CISA exploitation reports, and Project Zero patch dates. Report
identifiers that are not exact CVE identifiers are quarantined in
`report_identifier_exclusions.json`, without guessing corrections. Missing patch
dates and unparseable history vectors have separate audit files.

## Product signals (schema 4)

Schema 4 inherits all schema-3 files byte for byte and adds six manifest-pinned
files. `manifest.products.parent_manifest_sha256` pins the parent release.
`product_sources.json` pins verified NVD feed, history and CVE Program archive
bytes and their provenance digests. No inherited file is rewritten.

`configurations.jsonl` contains `[column, effective_day, roots]`.
`affected_products.jsonl` contains `[column, effective_day, entries]`.
Both are ordered by column and then UTC day ordinal, with publication baselines,
one authoritative value per day, and transitions visible at day close. `null`
is unknown; `[]` is known absence. Product values can be present before the
release's first replay day; reader queries still require its declared window.

Each configuration root has `operator` (`AND`/`OR`), `negate`, `children` and
`matches`. Matches retain `criteria`, `vulnerable`, `product` (the escaped CPE
2.3 part/vendor/product triple), and any of `versionStartIncluding`,
`versionStartExcluding`, `versionEndIncluding`, `versionEndExcluding`.
Literal punctuation in criteria is consistently escaped: plain parentheses,
plus signs and slashes in history compare with escaped feed spellings. Existing
escapes remain intact, including literal wildcards and escaped hyphens; wildcard
semantics are not collapsed.
Empty bound strings in source feeds are retained literally, not interpreted as
valid numeric bounds. Match UUIDs are not product facts. Children, matches and
roots are canonical multisets: sorting removes serialization order, duplicates
retain multiplicity. Feed wrappers with no operator expose their root nodes;
AND configurations retain their explicit root. Prerequisite CPEs remain present
with `vulnerable=false`; they do not assert that an asset is itself vulnerable.

History strings of exactly 32,000 characters are conservatively treated as
possibly truncated, including strings ending on a complete CPE. Longer, intact
strings remain supported.

CPE remap details can describe only changed matches within an OR node. A
match-only OR delta is applied inside a containing OR only when that location
is unique; unchanged siblings and AND prerequisites are preserved. Ambiguous
locations or unsupported structural partial edits fail verification.

Reconstruction undoes configuration edits newest first, including
history after the replay end needed to reach the terminal feed state. An undo
whose expected root is absent, an unparseable detail, or a nonempty residual at
a received origin makes the value unknown strictly before that event day.
The day-close state remains trusted. Receipt establishes an empty pre-origin
state. Without receipt, no configuration events means the final value is
assumed present from publication; with configuration events, the baseline before
the first known event is empty. This last rule can suppress genuine earlier
configurations for old CVEs whose initial analysis predates the history window.

Affected entries retain `source` (`cna`/`adp`), provider org ID, container
`date_updated`, the entire original `affected` object, derived `cpe_products`
triples, and `cpe_errors` for unparseable CPEs. Version statuses and ranges,
platforms, modules, package URLs and default statuses are preserved.

The archived NVD `Affected` details are **opaque received/modified notices with
links to current records**. They contain no before/after products. With such
history, products are unknown until the later of the last notice day, record
publication and record/container update day; the archive's terminal value is
then used. That is a conservative terminal trust boundary, not evidence that
the terminal products existed at the first notice. Earlier record versions
cannot be recovered offline from the provided inputs. Without notices, the
explicit assumption is that the archive's affected entries were present at the
CVE Program record's publication date (never visible before NVD publication).
A missing record or publication date remains unknown.

`product_trust.jsonl` stores `[column, configuration_trust_day,
configuration_rule, affected_trust_day, affected_rule]`. Configuration rules are
`received_empty_origin`, `events_empty_baseline`,
`no_events_final_at_publication`; affected rules are
`opaque_history_terminal_bound`, `publication_assumption`, `record_missing`.
Zero trust day means no failed undo/opaque-history boundary, not proof that
publication assumptions were observed. `product_reconstruction_failures.jsonl`
stores `[column, created, change_id, configuration_detail_index, reason]`.
`affected_notices.jsonl` stores `[column, created, change_id, notice]`, retaining
the notice text and its received/modified classification.

`SignalReader.configuration_facts(day)` and `affected_product_facts(day)`
return dictionaries from visible catalogue column to `(effective_day, value)`.
Both enforce publication, rejection episodes, inclusive change-day visibility
and the release window; calls may repeat or move backwards. Labels remain
outside both methods. Unknown values replace earlier facts, preventing carry
forward across trust gaps.

## CVE Program affected history (schema 5)

Schema 5 replaces only `affected_products.jsonl` in its schema-4 parent. Every
other parent data file, including NVD configurations, remains byte-identical.
It adds `affected_history_sources.json` and `affected_history_rules.jsonl`, both
manifest-pinned. `manifest.affected_history` pins the parent manifest, clone HEAD
identifier (without reading that commit), fixed upper bound, selected commit,
commit count, record-version count, product-change count and date assumptions.
Only ancestors of the fixed bound may be requested; an unrecognised revision is
rejected before its contents or metadata are read. Git replacements are disabled.

Affected entry values retain `source`, provider org ID, the complete `affected`
object (including all version statuses and `defaultStatus`), derived
`cpe_products` and `cpe_errors`. Container update timestamps are excluded because
a metadata-only update does not change affected products. Entries are sorted
canonically, with duplicates preserved. No NVD notice dates are used.

Each Git commit's UTC day is assumed to be its first public-availability day.
This is an assumption about the repository, not independently observed public
availability. A changed value takes effect at that day's close; successive
changes on the same day retain the last value in the Git history order. The
initial value is unknown until the first committed record. A committed empty
list is known absence; a deleted file becomes unknown. Products committed before
NVD publication become visible only at NVD publication under the inherited gate.
Records with missing CVE Program publication dates can still supply observed
committed values. Values after the release's last complete UTC day are omitted;
the terminal bound state is separately checked against the archive.

Rules rows are `[column, rule, first_commit_day, record_publication_day,
first_commit_hash]`, using nulls for missing records. `within_7_days` means the
first commit's UTC day is zero to seven days after the first available CVE
Program publication day in history. `late_import_unknown_before_first` means
more than seven days; no exception backdates imports. `committed_before_publication`
and `publication_missing` are explicit separate cases. `record_missing` remains
unknown throughout. Counts group the release catalogue by inherited NVD
publication year; an additional audit groups all history records by CVE Program
publication year, with missing years separate.

The affected columns in inherited `product_trust.jsonl`, the affected policy in
`manifest.products`, and opaque notices are schema-4 audit evidence, superseded
by schema 5's `affected_history` and new rules file. Their NVD fields continue to
apply unchanged. Readers keep the same publication, rejection, window and
unknown-versus-absence behavior.

## Exploit-code availability (schema 8)

Schema 8 derives from the schema-6 evidence release. Every parent data file is
byte-identical, including the label files and the parent EPSS and LEV. The
manifest pins the parent, dates and source provenance under `exploit_code`.
`exploit_code.npz` contains three catalogue-aligned arrays.

- `exploit_code_day` is the earliest usable CISA ADP or inthewild UTC day ordinal.
- `exploit_code_source` is a mask with bit 0 for `cisa_adp` and bit 1 for
  `inthewild`. Both bits are set when the earliest source days tie.
- `exploit_or_evidence_day` is the earliest of the code day, the extended public
  non-KEV evidence day and the KEV listing day.

Zero denotes a missing date or empty source mask. Prepublication source dates
are retained. Decision views and lookups show these fields from the later of
the source day and catalogue publication, subject to the existing CVE status
gates. The union day can appear before the code day. Raw label columns remain
in the evaluation files.

Import `SignalReader` from `vulnasof.signals.reader`. Its `exploit_code(cve,
day=...)` method returns the three values for one catalogue CVE, with a tuple of
source names. The optional `day` is a UTC ordinal in the release window and
defaults to the cutoff. `view(day)` has the same fields as arrays aligned to
`identifiers`. In older releases, these view fields are `None` and the per-CVE
method raises `ValueError`.
