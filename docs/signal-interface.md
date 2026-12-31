# Decision-time signal interface

**Status: draft for review.** The replay line maintains this interface. The simulation line reads a pinned release of it.

The interface keeps two things apart: what a defender could see on a given day, and what is used afterwards to score a decision. Defender-side code reads only the first.

## Signals

Every signal is a dated fact. `effective_day` is the first UTC day on which the fact was public.

| Signal | Fields | Availability |
| --- | --- | --- |
| Publication | `cve_id`, `published_day` | Available |
| CVSS | `cve_id`, `scorer` (`nist`, `cna`, `cisa_adp`), `effective_day`, `vector`, `base_score` | Available |
| EPSS | `cve_id`, `day`, `score`, `model_version` | Available |
| KEV listing | `cve_id`, `listed_day` | Available |
| SSVC | `cve_id`, `assessed_day`, `exploitation`, `automatable`, `technical_impact` | Available |
| Description | `cve_id`, `effective_day`, `text` (English) | Available |
| CWE | `cve_id`, `effective_day`, `cwe_ids` | Available |
| NVD configurations | `cve_id`, `effective_day`, Boolean roots, CPE matches and bounds | Schema 4 |
| CNA/ADP affected | `cve_id`, `effective_day`, source/provider, full affected entries | Schema 4; historical limits below |

## Decision view

The decision view for day *t* gives, for each CVE published on or before *t*, the latest value of each signal whose `effective_day` is on or before *t*. A signal with no such value is absent.

A KEV listing appears in the view from its `listed_day`. Before that day the view carries no trace of it.

## Labels

| Field | Meaning |
| --- | --- |
| `cve_id` | The labelled CVE |
| `label_set` | `kev` or `earliest_evidence` |
| `label_day` | The day the label takes effect |
| `source` | The record the day comes from |

The label store is read by evaluators and by environment generators that need exploitation timing. Policies, planners and anything else acting for the defender never read it. The replay pipeline enforces this with a test on module imports.

## Releases

A release is a directory with the signal files, the label files and a `manifest.json` that records the schema version, the covered window, the digest of the provenance file and the digest of every file in the release. A consumer pins a release by the digest of its manifest and records that digest with its results.


## Product history and uncertainty

Schema 4 adds dated NVD CPE configurations and CNA/ADP affected entries without
rewriting inherited files. `SignalReader.configuration_facts(t)` and
`affected_product_facts(t)` return visible catalogue columns mapped to
`(effective_day, value)`, with `null` for unknown and `[]` for known absence.
Publication, rejection and release-window visibility follow the decision view.
Tree nodes retain AND/OR logic, negation, vulnerable flags and version bounds;
CPE products are `(part, vendor, product)` triples. See
[`vulnasof/signals/SCHEMA.md`](../vulnasof/signals/SCHEMA.md) for wire formats.

Configuration edits are undone newest first. Partial OR match deltas preserve
unchanged siblings only when their containing OR node is uniquely identifiable. A failed undo hides earlier days;
its event day's close stays available. With no receipt and no configuration
events, the terminal value is assumed present from publication. With events,
the pre-first-event baseline is empty. Rule frequencies and failed undos are
reported by publication year in `results/stage1/`.

The raw `Affected` history contains only notices linking to mutable current CVE
records. It cannot establish previous products. With notices, archive products
are exposed only from the later of the last notice and record/container update
(and publication), with earlier values unknown. With no notices, archive entries
are explicitly assumed present from the CVE Program publication day. No missing
record is treated as an empty affected set. These bounds and assumptions must
accompany downstream matching-gap and day-0 extraction results.

Schema 5 replaces CNA/ADP affected points using the CVE Program Git history up
to the pinned `a7a63eae47e4810785c55f3a3aaefe6bc0070f14` commit. A record's
commit UTC day is assumed to be its public-availability day. There is no
backdating, including for bulk imports more than seven days after publication;
values before the first commit remain unknown. All version statuses and default
statuses are retained. NVD configurations and all other parent files remain
byte-identical. Schema-5 affected provenance/rules supersede the affected
columns of the inherited stage-1 trust metadata; see the schema for details.
