# Replay input retrieval

`experiments.replay.fetch_inputs` retrieves selected public sources into an input
archive. It does not build a signal release or run a replay. Invoke it from the
repository root; `--help` documents the arguments.

Required arguments are `--output`, inclusive UTC dates `--start` and `--end`,
`--latest-allowed-day`, and one or more `--sources` from `epss`, `nvd-history`,
`kev`, and `nvd-feeds`. Reversed ranges, repeated sources, and an end beyond the explicit
latest day are rejected before any retrieval or archive creation.

KEV is a current CSV snapshot, not a historical endpoint. A request including
KEV is also rejected when the current UTC retrieval day exceeds the allowed
day. This check is repeated immediately before the KEV request, and a response
arriving on a later, disallowed day is not archived. Historical EPSS and NVD
requests can be made separately. No authentication, API key, or identifying
client metadata is accepted; every attempt uses `python-research-client/0.1`.

NVD year and modified feeds are current snapshots too. `nvd-feeds` applies the
same current UTC retrieval-day guard before archive creation and each request,
and checks both response receipt and feed-generation dates against the bound.
It retrieves year feeds from 2002 through the current UTC year and the modified
feed; `--nvd-first-year` sets a later starting feed year when needed. The 2002
feed includes earlier CVE years. Files preserve their received gzip bytes under
`nvd_feeds/YYYY-MM-DD/nvdcve-2.0-{year|modified}.json.gz`. The dated directory
can be supplied to the snapshot builder, which reads the root provenance TSV.
Same-day verified files resume; a new UTC date creates a new archive. These
requests use a 180-second timeout, six attempts, 20-second linear retry steps
and 0.6-second post-request pacing. Unexpected format/counts and future feed
timestamps fail before archiving. Live service behavior is not an offline test.

## Archive layout and provenance

- `epss_daily/epss_scores-YYYY-MM-DD.csv.gz` preserves the received gzip bytes.
- `nvd_history/YYYY-MM-DD_NNNNNNN.json.gz` stores a gzip of the exact JSON body;
  the date is the window start and the seven-digit number is the event offset.
- `labels/known_exploited_vulnerabilities-YYYY-MM-DD.csv` preserves the received
  CSV, named for its UTC retrieval date.
- `provenance.tsv` has columns `file`, `url`, `retrieved_at`, `sha256`, `bytes`.
  Each input has one row. History digests and byte counts describe the expanded
  JSON body; EPSS and KEV describe stored/received bytes.
- `fetch_summary.json` is a generated run summary, not a retrieved input.

NVD windows cover at most 120 calendar dates, from 00:00:00.000Z on the first day
through 23:59:59.999Z on the last. The next window starts on the next date. Each
request asks for 5,000 events. Offsets advance by events actually returned, and
completion requires the saved count to equal the unchanged declared total.
Unexpected offsets, short windows, excess events, changed totals, duplicate
change identifiers, and out-of-window event dates fail before archiving the bad
page. Empty windows are valid and produce an archived empty page.

The existing release builder accepts these paths and the provenance convention;
pass the selected dated CSV as its `--kev` argument. Retrieval checks EPSS gzip
integrity, headers and model dates; complete score-row validation remains in the
release builder's source parser. KEV validation checks required columns, CVE
identifiers, dates, and uniqueness. UTF-8 CSVs with or without a byte-order mark
are accepted without changing the archived bytes.

## Pacing, retries, and resume

| Source | Timeout | Attempts | Linear retry step | Post-request pacing |
| --- | --- | --- | --- | --- |
| EPSS | 60 seconds | 8 | 15 seconds | 0.4 seconds |
| NVD history | 180 seconds | 6 | 20 seconds | 6.5 seconds |
| KEV | 90 seconds | 6 | 20 seconds | 0.6 seconds |

Network failures, incomplete HTTP reads, and unsuccessful HTTP statuses retry
within these bounds. Errors name the URL. Malformed content fails validation
without retrying a successful HTTP request. EPSS 403 and 404 mean unavailable;
they are reported as missing dates, paced, and not retried. Other sources do not
treat these statuses as missing. A missing EPSS date has no archive/provenance
row and is checked again on resume.

A completed file is reused only when its URL, SHA-256, and size match its
provenance. Resume makes no request and incurs no pacing for such files. Files
without a row, or rows whose files are missing, are requested again. A valid
staged archive can finish an interrupted provenance commit without a request.
Corrupted archives or conflicting query URLs fail instead of being overwritten
silently. In particular, extending a previously clipped NVD window changes its
query but not its filename; use a fresh archive directory for that changed query.
Use one retrieval process per archive directory.

The HTTP transport, UTC clock, and sleep callable are injected into the run.
The production entry point constructs them once; offline tests use fake replies,
fake time, and temporary directories.
