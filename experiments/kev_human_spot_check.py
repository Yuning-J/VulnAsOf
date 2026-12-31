"""Prepare a blinded human KEV spot check and score a completed sheet later."""
import argparse
from collections import Counter
import csv
from math import sqrt
from pathlib import Path
from random import Random

from experiments.kev_truth_audit_score import VERDICTS, agreement, read_rows, read_verdicts, validate_key
from experiments.kev_truth_audit_units import ANNOTATOR_FIELDS, KEY_FIELDS, SHEET_FIELDS, UNIT_FIELDS
from vulnasof.signals.files import sha256_file, write_csv, write_json

AUDIT = Path('results/kev_truth_audit')
DESTINATION = AUDIT / 'human_spot_check_v1'
SEED = 20261213
EXPECTED_EDITS = {'removed': 16, 'added': 23}
GROUPS = ('edited', 'random')
PUBLIC_FIELDS = tuple(filter(
    lambda field: field not in ('unit_id', 'cna_adp_affected_entries', *ANNOTATOR_FIELDS),
    SHEET_FIELDS,
))
HUMAN_FIELDS = ('unit_id', *PUBLIC_FIELDS, *ANNOTATOR_FIELDS)
MAPPING_FIELDS = ('human_id', 'unit_id', 'group')
EDIT_FIELDS = (*UNIT_FIELDS, 'tier', 'direction')
INSTRUCTIONS = """# KEV product spot check

Work independently from this CSV. Keep the identifier and all supplied context
intact. Avoid consulting the audit key, earlier annotations or adjudication.

For each CVE, judge the product identified by `part`, `vendor` and `product`.
Use the CPE title to help identify the product and consider all its versions,
even when the title names a specific version.

Use only vendor or other primary sources. Start with the vendor security
advisory, then consult primary sources such as the project's security page,
a distribution advisory or the original CVE record as needed. Use no language
model or AI assistant for search, reading or translation.

- Enter `yes` if the vendor confirms that any version of the product is affected.
- Enter `no` only if a source explicitly excludes the product.
- Enter `unclear` when primary sources leave the product's status unresolved.

Record one URL in `evidence_url` per verdict. For `unclear`, use the most
informative primary source you consulted. Enter the published affected versions
or range in `affected_versions`, or record that the source gives no specific
versions. Use `notes` for relevant aliases, editions, conflicting evidence or
the reason a verdict remains unclear. Save the completed sheet as CSV.
"""
REPORT = """# Human-only KEV product spot check

Of the 658 audit units, this sample includes all 39 adjudicated membership
edits (16 removals and 23 additions) and 60 units drawn uniformly without
replacement from the other 619. The draw uses the order of the original key.
Separate Python `Random(20261213)` instances draw the random units and
shuffle the combined sample. The shuffle precedes assignment of H001–H099.

## Blinding checks

- Reconstructed the exact edited membership and direction from the key and
  adjudication and checked them against the replay edit file.
- Checked the saved sheet's exact header and column order against the public
  field allowlist plus the four blank annotation fields. The sheet contains no
  tier, NVD membership, admission flags, inventory count, sample group,
  original unit ID or prior verdict fields.
- Compared the saved context fields verbatim with both original blank sheets
  and checked product identities against the key.
- Checked that the saved IDs are unique and sequential in shuffled order and
  map one-to-one to the sampled units. Checked that groups are interleaved and
  that the order differs from the key and both original sheets restricted to
  those units.

Give the researcher only `sheet_human.csv` and `INSTRUCTIONS.md`.

## Scoring after annotation

Run from the repository root:

```sh
.venv/bin/python -m experiments.kev_human_spot_check score FILLED_SHEET \\
  results/kev_truth_audit/human_spot_check_v1/mapping.csv
```

The scorer writes JSON to standard output. Agreement is descriptive, with
no pass threshold. The overall estimate describes this deliberately enriched
sample. Cohen's kappa treats `unclear` as a third nominal verdict. An edit is
supported when the human verdict matches the adjudicated direction.

The adjudication CSV has no evidence URL field. The reference URL in each
disagreement comes from the earlier human audit sheet, whose verdict is checked
against the adjudication before the URL is used.

The human spot check is awaiting annotation.
"""


def edited_units(key, adjudication, replay_edits):
    """Check the replay edits against the membership changes implied by the audit."""
    expected = {}
    for unit_id, unit in key.items():
        verdict = adjudication[unit_id]['affected']
        if verdict == 'no' and unit['in_nvd_truth'] == '1':
            expected[unit_id] = 'removed'
        if (verdict == 'yes' and unit['in_nvd_truth'] == '0'
                and '1' in (unit['admitted_either'], unit['admitted_terminal'])):
            expected[unit_id] = 'added'
    if Counter(expected.values()) != EXPECTED_EDITS or expected.keys() != replay_edits.keys():
        raise ValueError('Adjudication and replay must identify the same 16 removals and 23 additions')
    for unit_id, edit in replay_edits.items():
        unit = key[unit_id]
        if (edit['direction'] != expected[unit_id]
                or any(edit[field] != unit[field] for field in (*UNIT_FIELDS, 'tier'))):
            raise ValueError(f'Replay edit differs from the key or adjudication for {unit_id}')
    return expected


def sample_units(unit_ids, edited, random_count, seed):
    """Draw from the unedited pool, shuffle both groups, and assign new IDs."""
    remaining = []
    sampled = []
    for unit_id in unit_ids:
        if unit_id in edited:
            sampled.append((unit_id, 'edited'))
        else:
            remaining.append(unit_id)
    for unit_id in Random(seed).sample(remaining, random_count):
        sampled.append((unit_id, 'random'))
    Random(seed).shuffle(sampled)
    mapping = []
    for position, (unit_id, group) in enumerate(sampled, 1):
        mapping.append((f'H{position:03d}', unit_id, group))
    return mapping


def human_sheet_rows(mapping, context):
    """Project the public context and start each annotation field empty."""
    rows = []
    for human_id, unit_id, _ in mapping:
        public = tuple(map(context[unit_id].__getitem__, PUBLIC_FIELDS))
        rows.append((human_id, *public, *('',) * len(ANNOTATOR_FIELDS)))
    return rows


def verify_blinding(destination, mapping, context_sheets, key):
    """Check the saved sheet and mapping against the sample and both originals."""
    with (destination / 'sheet_human.csv').open(newline='', encoding='utf-8') as handle:
        header = next(csv.reader(handle))
    sheet = read_rows(destination / 'sheet_human.csv', HUMAN_FIELDS)
    saved_mapping = read_rows(destination / 'mapping.csv', MAPPING_FIELDS)
    expected_ids = []
    original_ids = []
    groups = []
    for position, (human_id, unit_id, group) in enumerate(mapping, 1):
        expected_ids.append(f'H{position:03d}')
        original_ids.append(unit_id)
        groups.append(group)
        row = sheet[human_id]
        saved = saved_mapping[unit_id]
        if (saved['human_id'], saved['group']) != (human_id, group):
            raise ValueError(f'Saved mapping differs from the sampled assignment for {human_id}')
        if any(row[field] for field in ANNOTATOR_FIELDS):
            raise ValueError(f'Nonempty annotation in the blank sheet for {human_id}')
        for original in context_sheets:
            if any(row[field] != original[unit_id][field] for field in PUBLIC_FIELDS):
                raise ValueError(f'Public context differs from an original sheet for {human_id}')
    if (tuple(header) != HUMAN_FIELDS or list(sheet) != expected_ids or list(saved_mapping) != original_ids
            or not sheet.keys().isdisjoint(key)):
        raise ValueError('Blinded sheet header or identifier order differs from the sample')
    transitions = sum(left != right for left, right in zip(groups, groups[1:]))
    if transitions < 2:
        raise ValueError('Sample groups are not interleaved')
    for original in (key, *context_sheets):
        source_order = list(filter(saved_mapping.__contains__, original))
        if original_ids == source_order:
            raise ValueError('Blinded order matches an input order')


def generate():
    """Write the fixed spot check to a fresh destination."""
    if DESTINATION.exists() or DESTINATION.is_symlink():
        raise FileExistsError(DESTINATION)
    key_path = AUDIT / 'key.csv'
    adjudication_path = AUDIT / 'adjudication_v1.csv'
    edits_path = AUDIT / 'replay_audited_v1' / 'edits.csv'
    guide_path = AUDIT / 'ANNOTATION_GUIDE.md'
    key = read_rows(key_path, KEY_FIELDS)
    validate_key(key, key_path)
    adjudication = read_verdicts(adjudication_path, key, adjudication=True)
    if len(key) != 658 or key.keys() != adjudication.keys():
        raise ValueError('The key and adjudication must cover the same 658 units')
    edited = edited_units(key, adjudication, read_rows(edits_path, EDIT_FIELDS))
    mapping = sample_units(key, edited, 60, SEED)

    inputs = [key_path, adjudication_path, edits_path, guide_path]
    context_sheets = []
    for name in ('sheet_annotator_1.csv', 'sheet_annotator_2.csv'):
        path = AUDIT / name
        original = read_rows(path, HUMAN_FIELDS)
        if original.keys() != key.keys():
            raise ValueError(f'{path}: unit ID set differs from the key')
        for unit_id, row in original.items():
            if (any(row[field] != key[unit_id][field] for field in UNIT_FIELDS[1:])
                    or any(row[field] for field in ANNOTATOR_FIELDS)):
                raise ValueError(f'{path}: expected original blank context for {unit_id}')
        inputs.append(path)
        context_sheets.append(original)

    DESTINATION.mkdir()
    write_csv(DESTINATION / 'sheet_human.csv', HUMAN_FIELDS, human_sheet_rows(mapping, context_sheets[0]))
    write_csv(DESTINATION / 'mapping.csv', MAPPING_FIELDS, mapping)
    verify_blinding(DESTINATION, mapping, context_sheets, key)
    (DESTINATION / 'INSTRUCTIONS.md').write_text(INSTRUCTIONS, encoding='utf-8')
    (DESTINATION / 'REPORT.md').write_text(REPORT, encoding='utf-8')

    input_digests = {}
    for path in inputs:
        input_digests[str(path.relative_to(AUDIT))] = sha256_file(path)
    output_digests = {}
    for filename in ('sheet_human.csv', 'mapping.csv', 'INSTRUCTIONS.md', 'REPORT.md'):
        output_digests[filename] = sha256_file(DESTINATION / filename)
    write_json(DESTINATION / 'summary.json', {
        'seed': SEED,
        'counts': {'population': len(key), 'random_pool': len(key) - len(edited),
                   'sample': len(mapping), 'edited': len(edited), 'random': len(mapping) - len(edited),
                   **EXPECTED_EDITS},
        'inputs_sha256': input_digests,
        'outputs_sha256': output_digests,
    })


def wilson_95(matches, total):
    """Return the Wilson score interval for an agreement share."""
    if not total:
        return None
    z = 1.959963984540054
    share = matches / total
    adjustment = 1 + z * z / total
    center = (share + z * z / (2 * total)) / adjustment
    radius = z * sqrt((share * (1 - share) + z * z / (4 * total)) / total) / adjustment
    return [max(0.0, center - radius), min(1.0, center + radius)]


def score(sheet_path, mapping_path, adjudication_path, evidence_path):
    """Compare a complete sheet with adjudicated labels and linked evidence."""
    sheet = read_rows(sheet_path, HUMAN_FIELDS)
    mapping = read_rows(mapping_path, MAPPING_FIELDS)
    by_human_id = {}
    for unit_id, row in mapping.items():
        human_id = row['human_id']
        if not human_id or human_id in by_human_id or row['group'] not in GROUPS:
            raise ValueError(f'Invalid mapping for {unit_id}')
        by_human_id[human_id] = row
    if not sheet or sheet.keys() != by_human_id.keys():
        raise ValueError('Filled sheet must contain exactly the human IDs in the mapping')
    for human_id, row in sheet.items():
        if not row['affected'].strip():
            raise ValueError(f'Empty affected verdict for {human_id}')
    adjudication = read_rows(adjudication_path, ('unit_id', 'affected'))
    evidence = read_rows(evidence_path, (*UNIT_FIELDS, 'affected', 'evidence_url'))
    pairs = {'overall': [], 'edited': [], 'random': []}
    disagreements = []
    for human_id, row in sheet.items():
        entry = by_human_id[human_id]
        unit_id, group = entry['unit_id'], entry['group']
        if unit_id not in adjudication or unit_id not in evidence:
            raise ValueError(f'Missing adjudication or evidence for {human_id}')
        reference = adjudication[unit_id]['affected']
        prior = evidence[unit_id]
        if row['affected'] not in VERDICTS or reference not in VERDICTS:
            raise ValueError(f'Invalid affected verdict for {human_id}')
        if (prior['affected'] != reference or not prior['evidence_url'].strip()
                or any(row[field] != prior[field] for field in UNIT_FIELDS[1:])):
            raise ValueError(f'Evidence source or product identity differs for {human_id}')
        pair = (row['affected'], reference)
        pairs['overall'].append(pair)
        pairs[group].append(pair)
        if pair[0] != pair[1]:
            disagreements.append({
                'human_id': human_id, 'group': group, 'unit_id': unit_id,
                'human_affected': pair[0], 'adjudicated_affected': pair[1],
                'human_evidence_url': row['evidence_url'],
                'prior_human_evidence_url': prior['evidence_url'],
            })

    metrics = {}
    for group, group_pairs in pairs.items():
        total = len(group_pairs)
        matches = sum(human == reference for human, reference in group_pairs)
        raw, kappa = agreement(group_pairs)
        metrics[group] = {'units': total, 'matches': matches, 'raw_agreement': raw,
                          'cohens_kappa': kappa, 'agreement_wilson_95': wilson_95(matches, total)}
    return {'agreement': metrics, 'disagreements': disagreements,
            'edited_support': {'supported': metrics['edited']['matches'], 'total': metrics['edited']['units']}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('generate', help='Generate the fixed human spot check')
    scoring = commands.add_parser('score', help='Print descriptive scores for a completed human sheet')
    scoring.add_argument('sheet', type=Path)
    scoring.add_argument('mapping', type=Path)
    scoring.add_argument('--adjudication', type=Path, default=AUDIT / 'adjudication_v1.csv')
    scoring.add_argument('--evidence', type=Path, default=AUDIT / 'sheet_annotator_1_working.csv')
    args = parser.parse_args()
    try:
        if args.command == 'generate':
            generate()
        else:
            print(json.dumps(score(args.sheet, args.mapping, args.adjudication, args.evidence), indent=2))
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f'{parser.prog}: {error}\n')


if __name__ == '__main__':
    main()
