"""Join reviewed primary-cause annotations to the full 100-case error sample."""
import json
from pathlib import Path

from vulnasof.signals.files import write_csv


def write_error_report(directory):
    sample = json.loads((directory / 'mismatch_sample.json').read_text())
    annotations = json.loads((directory / 'error_annotations.json').read_text())
    if len(sample['sample']) != 100:
        raise ValueError('Expected exactly 100 reviewed mismatches')
    fields = ['cve', 'published', 'cause', 'note', 'affected_names', 'true_products', 'predicted_products', 'false_positives', 'false_negatives']
    rows = []
    markdown = ['# Normalized matching: 100 reviewed mismatches\n',
        f"Population: {sample['population']:,} unequal product sets, evaluated on {sample['day']}. {sample['sampling']}\n",
        'Causes are name-based analyst hypotheses, with one primary cause per CVE. Vendor-renamed cases suggest a namespace/owner change; the historical rename chronology is not established offline. All names and product sets are retained without truncation below and in `error_analysis.csv`. No method or threshold was adjusted after this review.\n',
        '| CVE (NVD publication date) | Primary cause | CNA/ADP vendor / product | Final vulnerable CPE triples | Returned CPE triples | Cause note |',
        '| --- | --- | --- | --- | --- | --- |']
    for mismatch in sample['sample']:
        identifier = mismatch['cve']
        if identifier not in annotations:
            raise ValueError('Unreviewed mismatch: ' + identifier)
        annotation = annotations[identifier]
        row = [identifier, mismatch['published'], annotation['cause'], annotation['note']]
        for field in fields[4:]:
            row.append(json.dumps(mismatch[field], ensure_ascii=False))
        rows.append(row)
        cells = [identifier + ' (' + mismatch['published'] + ')', annotation['cause'], row[4], row[5], row[6], annotation['note']]
        escaped = []
        for cell in cells:
            escaped.append(cell.replace('|', '\\|').replace('\n', ' '))
        markdown.append('| ' + ' | '.join(escaped) + ' |')
    write_csv(directory / 'error_analysis.csv', fields, rows)
    (directory / 'ERROR_ANALYSIS.md').write_text('\n'.join(markdown) + '\n')


if __name__ == '__main__':
    write_error_report(Path('results/stage2'))
