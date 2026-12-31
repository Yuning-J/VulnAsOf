"""Shared web annotation requests, billing and transcript checkpoints."""
from contextlib import contextmanager
from decimal import Decimal
from hashlib import sha256
import json
import logging
from operator import methodcaller
from pathlib import Path
from tempfile import NamedTemporaryFile


MODEL = 'claude-opus-5-5'
TOKEN_FIELDS = ('input_tokens', 'output_tokens', 'cache_creation_input_tokens', 'cache_read_input_tokens')
SERVER_TOOL_USAGE_FIELDS = ('web_search_requests', 'web_fetch_requests')
MAX_CONTINUATIONS = 5
MAX_RETRIES = 2
REQUEST_SETTINGS = {
    'model': MODEL,
    'max_tokens': 64000,
    'output_config': {'effort': 'high'},
    'betas': ['server-side-fallback-2026-07-01'],
    'fallbacks': 'default',
}
WEB_TOOLS = (
    {'type': 'web_search_20260209', 'name': 'web_search', 'max_uses': 8},
    {'type': 'web_fetch_20260209', 'name': 'web_fetch', 'max_uses': 12},
)

# List prices at the time of writing, in USD per token or per web search.
INPUT_TOKEN_USD = Decimal('0.000004')
OUTPUT_TOKEN_USD = Decimal('0.000020')
CACHE_WRITE_TOKEN_USD = Decimal('0.000005')
CACHE_READ_TOKEN_USD = Decimal('0.00000020')
WEB_SEARCH_USD = Decimal('0.01')


def add_usage(total, usage):
    for field in TOKEN_FIELDS:
        if usage.get(field) is not None:
            total[field] = total.get(field, 0) + usage[field]
    server = usage.get('server_tool_use') or {}
    for field in SERVER_TOOL_USAGE_FIELDS:
        if server.get(field) is not None:
            counts = total.setdefault('server_tool_use', {})
            counts[field] = counts.get(field, 0) + server[field]


def estimated_cost(usage):
    return (usage.get('input_tokens', 0) * INPUT_TOKEN_USD
            + usage.get('output_tokens', 0) * OUTPUT_TOKEN_USD
            + usage.get('cache_creation_input_tokens', 0) * CACHE_WRITE_TOKEN_USD
            + usage.get('cache_read_input_tokens', 0) * CACHE_READ_TOKEN_USD
            + usage.get('server_tool_use', {}).get('web_search_requests', 0) * WEB_SEARCH_USD)


def converse(first_message, unit_count, request_settings, tools, system_prompt, client, cost, *,
             record_name, validate, reminder, retry_invalid):
    """Keep every turn and its billing metadata, including continuations and tool feedback."""
    messages = [first_message]
    turns = []
    usage = {}
    request_ids, served_models = [], []
    continuations = retries = 0
    result = {}
    status = 'failed'
    while True:
        request = {**request_settings, 'system': system_prompt, 'messages': messages.copy(), 'tools': tools}
        message = client.request(**request)
        response = message.to_dict(mode='json')
        request_id = getattr(message, '_request_id', None)
        served_model = message.model
        turns.append({'request': request, 'response': response, 'request_id': request_id,
                      'served_model': served_model})
        request_ids.append(request_id)
        served_models.append(served_model)
        add_usage(usage, response.get('usage') or {})

        reason = message.stop_reason
        if reason == 'pause_turn':
            if continuations >= MAX_CONTINUATIONS:
                reason = 'continuations_exhausted'
                break
            continuations += 1
            messages.append({'role': 'assistant', 'content': message.content})
            continue

        if reason == 'tool_use':
            calls = []
            for block in response.get('content') or ():
                if isinstance(block, dict) and block.get('type') == 'tool_use':
                    calls.append(block)
            call = next((block for block in calls if block.get('name') == record_name), None)
            if not retry_invalid and (len(calls) != 1 or call is None):
                status, reason = 'invalid', 'expected_one_record_call'
                break
            if call is None:
                reason = 'missing_verdict_tool'
                break
            try:
                result = validate(call.get('input'))
            except ValueError as error:
                if not retry_invalid:
                    status, reason = 'invalid', 'invalid_schema'
                    turns[-1]['validation_error'] = str(error)
                    break
                feedback = [{'type': 'tool_result', 'tool_use_id': call['id'],
                             'is_error': True, 'content': str(error)}]
            else:
                status = 'completed'
                break
        elif reason == 'end_turn':
            feedback = reminder
        else:
            break

        if retries >= MAX_RETRIES:
            reason = 'retries_exhausted'
            if not retry_invalid:
                status = 'invalid'
            break
        retries += 1
        messages.extend(({'role': 'assistant', 'content': message.content},
                         {'role': 'user', 'content': feedback}))

    summary = {'status': status, 'reason': reason, 'units': unit_count, 'served_models': served_models,
               'request_ids': request_ids, 'usage': usage, 'estimated_cost_usd': float(cost(usage))}
    return turns, result, summary


@contextmanager
def atomic_output(path):
    """Replace the destination only after the complete output has been written."""
    with NamedTemporaryFile(mode='w', encoding='utf-8', newline='', dir=path.parent,
                            prefix=f'.{path.name}.', delete=False) as handle:
        temporary = Path(handle.name)
        try:
            yield handle
            handle.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def write_json(path, data):
    with atomic_output(path) as handle:
        json.dump(data, handle, ensure_ascii=False, allow_nan=False, indent=2, default=methodcaller('to_dict', mode='json'))
        handle.write('\n')


def register_transcript(manifest, output, transcript):
    summary = transcript['summary']
    manifest['cves'][transcript['cve']] = summary
    output.add(transcript)
    add_usage(manifest['usage'], summary['usage'])
    manifest['estimated_cost_usd'] = float(estimated_cost(manifest['usage']))


def check_run_options(destination, max_cost_usd, limit, resume):
    if not resume and destination.exists():
        raise FileExistsError(destination)
    budget = Decimal(str(max_cost_usd))
    if not budget.is_finite() or budget < 0:
        raise ValueError('max_cost_usd must be finite and nonnegative')
    if limit is not None and limit < 0:
        raise ValueError('limit must be nonnegative')
    return budget


def run_identity(sheet, guide, system_prompt, record_name):
    settings = {
        **REQUEST_SETTINGS,
        'tools': [*WEB_TOOLS, {'name': record_name, 'strict': True}],
        'max_continuations': MAX_CONTINUATIONS,
        'max_retries': MAX_RETRIES,
    }
    return {
        'model': MODEL,
        'effort': REQUEST_SETTINGS['output_config']['effort'],
        'settings': settings,
        'prompt_sha256': sha256(system_prompt.encode('utf-8')).hexdigest(),
        'guide_sha256': sha256(guide).hexdigest(),
        'sheet_sha256': sha256(sheet).hexdigest(),
    }


def run_annotation(groups, system_prompt, destination, client, *, identity, annotate_cve, output,
                   budget, limit, resume, clock):
    """Checkpoint one transcript per CVE and rebuild derived files from disk on resume."""
    logger = logging.getLogger(annotate_cve.__module__)
    manifest_path = destination / 'manifest.json'
    transcripts = destination / 'transcripts'
    if resume:
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        for field, value in identity.items():
            if manifest.get(field) != value:
                raise ValueError(f'Cannot resume: {field} differs from the manifest')
    else:
        destination.mkdir()
        manifest = {**identity, 'sdk_version': getattr(client, 'sdk_version', None),
                    'started_at': clock().isoformat()}

    manifest.update(status='running', finished_at=None, cves={}, usage={}, estimated_cost_usd=0.0)
    transcripts.mkdir(exist_ok=True)
    if resume:
        # A transcript can have reached disk before its sheet and manifest updates.
        for cve in groups:
            path = transcripts / f'{cve}.json'
            if path.is_file():
                register_transcript(manifest, output, json.loads(path.read_text(encoding='utf-8')))
    write_json(manifest_path, manifest)
    output.write()

    processed = 0
    status = 'completed'
    for cve, units in groups.items():
        if cve in manifest['cves']:
            continue
        if estimated_cost(manifest['usage']) >= budget:
            status = 'stopped_at_cost_limit'
            break
        if limit is not None and processed >= limit:
            status = 'stopped_at_limit'
            break
        transcript = annotate_cve(cve, units, system_prompt, client)
        write_json(transcripts / f'{cve}.json', transcript)
        register_transcript(manifest, output, transcript)
        output.write()
        write_json(manifest_path, manifest)
        logger.info('%s, %d units, %s, $%.6f', cve, transcript['summary']['units'], transcript['summary']['status'],
                    manifest['estimated_cost_usd'])
        processed += 1

    manifest.update(status=status, finished_at=clock().isoformat())
    write_json(manifest_path, manifest)
    return manifest
