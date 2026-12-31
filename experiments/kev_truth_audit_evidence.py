"""Build frozen evidence packets for LLM-2 from the pages LLM-1 fetched.

A packet holds, for one CVE, the text of every page that LLM-1's web_fetch calls
returned, deduplicated by URL in order of first fetch. LLM-1's verdicts,
reasoning, search results and the excerpts it printed are left out, so LLM-2
judges the same pages independently. When the pages exceed the character budget,
each page keeps its opening and the passages around the CVE identifier and the
listed vendor and product names; the selection depends only on the page text and
the sheet, never on how LLM-1 read the page.

Packets are immutable: a later run adds packets for newly annotated CVEs and
refuses to change an existing one.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

from experiments.kev_truth_audit_model import read_sheet, write_json

BUDGET_CHARACTERS = 240_000
HEAD_CHARACTERS = 1_500
WINDOW_CHARACTERS = 1_000
MINIMUM_TERM_LENGTH = 3
GAP_MARKER = '\n[...]\n'
SETTINGS = {'budget_characters': BUDGET_CHARACTERS, 'head_characters': HEAD_CHARACTERS,
            'window_characters': WINDOW_CHARACTERS, 'minimum_term_length': MINIMUM_TERM_LENGTH}


def fetched_pages(transcript):
    """Return the text pages and the non-text documents of successful fetches, first fetch per URL."""
    pages = []
    omitted = []
    seen = set()
    for turn in transcript['turns']:
        for block in turn['response']['content']:
            if block.get('type') != 'web_fetch_tool_result' or block['content'].get('type') != 'web_fetch_result':
                continue
            url = block['content']['url']
            if url in seen:
                continue
            seen.add(url)
            source = block['content']['content']['source']
            if source['type'] == 'text':
                pages.append({'url': url, 'retrieved_at': block['content'].get('retrieved_at'),
                              'text': normalise(source['data'])})
            else:
                omitted.append({'url': url, 'media_type': source.get('media_type')})
    return pages, omitted


def normalise(text):
    text = re.sub(r'[ \t]+', ' ', text)
    text = re.sub(r'\n[ \n]*\n', '\n\n', text)
    return text.strip()


def search_terms(cve, units):
    """Lower-case CVE identifier, vendor and product names, with underscores also read as spaces."""
    terms = [cve.lower()]
    for unit in units:
        for name in (unit['vendor'], unit['product']):
            for term in (name.lower(), name.lower().replace('_', ' ')):
                if len(term) >= MINIMUM_TERM_LENGTH and term not in terms:
                    terms.append(term)
    return terms


def allocate(lengths, budget):
    """Split the budget so short pages stay whole and long pages share what they leave."""
    allowances = [0] * len(lengths)
    remaining = budget
    order = sorted(range(len(lengths)), key=lengths.__getitem__)
    for position, index in enumerate(order):
        allowances[index] = min(lengths[index], remaining // (len(lengths) - position))
        remaining -= allowances[index]
    return allowances


def excerpt(text, terms, allowance):
    """Keep the opening and windows around term matches, in page order, up to the allowance."""
    if len(text) <= allowance:
        return text
    lowered = text.lower()
    spans = [(0, HEAD_CHARACTERS)]
    for term in terms:
        start = lowered.find(term)
        while start >= 0:
            spans.append((max(0, start - WINDOW_CHARACTERS), start + len(term) + WINDOW_CHARACTERS))
            start = lowered.find(term, start + 1)
    spans.sort()
    merged = [list(spans[0])]
    for start, end in spans[1:]:
        if start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    pieces = []
    remaining = allowance
    for start, end in merged:
        if remaining <= 0:
            break
        end = min(end, len(text), start + remaining)
        pieces.append(text[start:end])
        remaining -= end - start
    return GAP_MARKER.join(pieces)


def build_packet(cve, units, transcript_bytes):
    pages, omitted = fetched_pages(json.loads(transcript_bytes))
    terms = search_terms(cve, units)
    lengths = []
    for page in pages:
        lengths.append(len(page['text']))
    documents = []
    for page, allowance in zip(pages, allocate(lengths, BUDGET_CHARACTERS)):
        text = excerpt(page['text'], terms, allowance)
        documents.append({'url': page['url'], 'retrieved_at': page['retrieved_at'],
                          'page_characters': len(page['text']), 'excerpted': text != page['text'], 'text': text})
    return {'cve': cve, 'settings': SETTINGS, 'source_transcript_sha256': sha256(transcript_bytes).hexdigest(),
            'terms': terms, 'documents': documents, 'omitted': omitted}


def write_packets(transcripts, sheet_path, destination):
    """Write a packet per sheet CVE with an LLM-1 transcript; return the packet digests by CVE."""
    groups, _ = read_sheet(Path(sheet_path).read_text(encoding='utf-8'))
    destination.mkdir(exist_ok=True)
    for cve, units in groups.items():
        transcript = transcripts / f'{cve}.json'
        if not transcript.is_file():
            continue
        packet = build_packet(cve, units, transcript.read_bytes())
        path = destination / f'{cve}.json'
        if path.exists():
            if json.loads(path.read_text(encoding='utf-8')) != packet:
                raise ValueError(f'Packet for {cve} would change; packets are immutable')
            continue
        write_json(path, packet)
    digests = {}
    for path in sorted(destination.glob('CVE-*.json')):
        digests[path.stem] = sha256(path.read_bytes()).hexdigest()
    write_json(destination / 'manifest.json', {'settings': SETTINGS, 'packets': digests})
    return digests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('transcripts', type=Path, help="directory of LLM-1's per-CVE transcripts")
    parser.add_argument('sheet', type=Path, help='blinded sheet given to both annotators')
    parser.add_argument('destination', type=Path)
    arguments = parser.parse_args()
    digests = write_packets(arguments.transcripts, arguments.sheet, arguments.destination)
    print(f'{len(digests)} packets in {arguments.destination}')


if __name__ == '__main__':
    main()
