"""Annotate the blinded KEV product sheet as LLM-2, from frozen evidence packets.

LLM-2 cannot browse. Each request carries the same sheet context LLM-1 received
plus the packet built from the pages LLM-1 fetched (kev_truth_audit_evidence), and
asks for the same record_verdicts tool call. CVEs without a packet are left blank
and listed as awaiting evidence, so a later resume can annotate them once LLM-1
has fetched their pages.
"""
from decimal import Decimal
from hashlib import sha256
import json
import logging
from operator import itemgetter
from pathlib import Path

from experiments.kev_truth_audit_model import (RECORD_TOOL_NAME, add_usage, converse, read_sheet, record_tool,
                                               user_message, write_json, write_sheet)

MODEL = 'deepseek-v4-pro'
REQUEST_SETTINGS = {
    'model': MODEL,
    'max_tokens': 64000,
    'thinking': {'type': 'enabled'},
    'output_config': {'effort': 'high'},
}
SYSTEM_PREAMBLE = (
    'You are one of several independent annotators. You cannot browse: judge each listed product only from '
    'the evidence documents supplied with the CVE, which are web pages fetched in advance, some shortened to '
    'the passages that mention the CVE, vendor or product. Follow the source order in the guide: the vendor '
    'security advisory first, then other primary sources such as the project’s repository or security page '
    'or a distribution advisory, and the CVE context last. A product is affected if any version ships the '
    'vulnerable code. Judge the product as a whole, even if its CPE title names a single version. A product '
    'that only receives a mitigation, revocation or detection update without containing the vulnerable code '
    'is unaffected. An affected module does not make other modules in the suite affected. Do not rely on '
    'vulnerability aggregators or third-party vulnerability databases among the documents. Use unclear only '
    'when no supplied source settles the question. For evidence_url, cite the URL of the document you relied '
    'on, or a reference URL from the CVE context if no document settles it. Finish by calling '
    f'{RECORD_TOOL_NAME} once with a verdict for every listed unit.'
)
NO_DOCUMENTS = ('No page could be fetched for this CVE. Judge from the CVE context above and cite one of its '
                'reference URLs.')

# DeepSeek list prices at peak hours, USD per token; off-peak is half, so estimates are upper bounds.
INPUT_TOKEN_USD = Decimal('0.00000132')
CACHE_READ_TOKEN_USD = Decimal('0.000000044')
OUTPUT_TOKEN_USD = Decimal('0.00000396')

LOGGER = logging.getLogger(__name__)


def estimated_cost(usage):
    return ((usage.get('input_tokens', 0) + usage.get('cache_creation_input_tokens', 0)) * INPUT_TOKEN_USD
            + usage.get('cache_read_input_tokens', 0) * CACHE_READ_TOKEN_USD
            + usage.get('output_tokens', 0) * OUTPUT_TOKEN_USD)


def evidence_text(packet):
    sections = ['Evidence documents (fetched in advance; you cannot fetch more):']
    for number, document in enumerate(packet['documents'], start=1):
        label = 'excerpt' if document['excerpted'] else 'full page'
        sections.append(f'=== Document {number}: {document["url"]} (retrieved {document["retrieved_at"]}, '
                        f'{label}) ===\n{document["text"]}')
    for document in packet['omitted']:
        sections.append(f'=== Not available as text: {document["url"]} ({document["media_type"]}) ===')
    if not packet['documents']:
        sections.append(NO_DOCUMENTS)
    return '\n\n'.join(sections)


def first_message(cve, units, packet):
    context = user_message(cve, units)['content']
    return {'role': 'user', 'content': [{'type': 'text', 'text': context},
                                        {'type': 'text', 'text': evidence_text(packet)}]}


def annotate_cve(cve, units, packet_bytes, system_prompt, client):
    unit_ids = list(map(itemgetter('unit_id'), units))
    packet = json.loads(packet_bytes)
    turns, verdicts, summary = converse(first_message(cve, units, packet), unit_ids, REQUEST_SETTINGS,
                                        [record_tool(unit_ids)], system_prompt, client, estimated_cost)
    summary['packet_sha256'] = sha256(packet_bytes).hexdigest()
    return {'cve': cve, 'turns': turns, 'verdicts': verdicts, 'summary': summary}


def register_transcript(manifest, verdicts, transcript, packets):
    summary = transcript['summary']
    cve = transcript['cve']
    if summary['packet_sha256'] != sha256((packets / f'{cve}.json').read_bytes()).hexdigest():
        raise ValueError(f'Cannot resume: the evidence packet for {cve} differs from the one annotated')
    manifest['cves'][cve] = summary
    verdicts.update(transcript['verdicts'])
    add_usage(manifest['usage'], summary['usage'])
    manifest['estimated_cost_usd'] = float(estimated_cost(manifest['usage']))


def annotate(sheet_path, guide_path, packets, destination, client, *, limit=None, max_cost_usd, resume=False,
             clock):
    """Annotate packet-backed CVEs in first-appearance order, using transcripts as checkpoints."""
    destination = Path(destination)
    packets = Path(packets)
    if not resume and destination.exists():
        raise FileExistsError(destination)
    budget = Decimal(str(max_cost_usd))
    if not budget.is_finite() or budget < 0:
        raise ValueError('max_cost_usd must be finite and nonnegative')
    if limit is not None and limit < 0:
        raise ValueError('limit must be nonnegative')

    sheet = Path(sheet_path).read_bytes()
    guide = Path(guide_path).read_bytes()
    system_prompt = SYSTEM_PREAMBLE + '\n\n' + guide.decode('utf-8')
    identity = {
        'model': MODEL,
        'settings': {**REQUEST_SETTINGS, 'tools': [{'name': RECORD_TOOL_NAME, 'strict': True}]},
        'prompt_sha256': sha256(system_prompt.encode('utf-8')).hexdigest(),
        'guide_sha256': sha256(guide).hexdigest(),
        'sheet_sha256': sha256(sheet).hexdigest(),
    }
    sheet_text = sheet.decode('utf-8')
    groups, positions = read_sheet(sheet_text)
    manifest_path = destination / 'manifest.json'
    transcripts = destination / 'transcripts'
    sheet_output = destination / 'sheet_model.csv'
    verdicts = {}
    if resume:
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        for field, value in identity.items():
            if manifest.get(field) != value:
                raise ValueError(f'Cannot resume: {field} differs from the manifest')
    else:
        destination.mkdir()
        manifest = {**identity, 'sdk_version': getattr(client, 'sdk_version', None),
                    'started_at': clock().isoformat()}

    awaiting = []
    for cve in groups:
        if not (packets / f'{cve}.json').is_file():
            awaiting.append(cve)
    manifest.update(status='running', finished_at=None, cves={}, usage={}, estimated_cost_usd=0.0,
                    awaiting_evidence=awaiting)
    transcripts.mkdir(exist_ok=True)
    if resume:
        for cve in groups:
            path = transcripts / f'{cve}.json'
            if path.is_file():
                register_transcript(manifest, verdicts, json.loads(path.read_text(encoding='utf-8')), packets)
    write_json(manifest_path, manifest)
    write_sheet(sheet_output, sheet_text, positions, verdicts)

    processed = 0
    status = 'completed'
    for cve, units in groups.items():
        if cve in manifest['cves'] or cve in awaiting:
            continue
        if estimated_cost(manifest['usage']) >= budget:
            status = 'stopped_at_cost_limit'
            break
        if limit is not None and processed >= limit:
            status = 'stopped_at_limit'
            break
        transcript = annotate_cve(cve, units, (packets / f'{cve}.json').read_bytes(), system_prompt, client)
        write_json(transcripts / f'{cve}.json', transcript)
        register_transcript(manifest, verdicts, transcript, packets)
        write_sheet(sheet_output, sheet_text, positions, verdicts)
        write_json(manifest_path, manifest)
        LOGGER.info('%s, %d units, %s, $%.6f', cve, len(units), transcript['summary']['status'],
                    manifest['estimated_cost_usd'])
        processed += 1

    manifest.update(status=status, finished_at=clock().isoformat())
    write_json(manifest_path, manifest)
    return manifest
