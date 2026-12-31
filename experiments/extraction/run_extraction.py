"""Send vulnerability descriptions to a locally served language model and store its replies.

Standalone: it needs only the Python standard library, so this one file can be copied to
the machine that serves the model. The server must offer the OpenAI-compatible chat
completions API. The vulnerability identifier is never sent to the model.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import gzip
import json
import os
from pathlib import Path
import sys
from time import sleep
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


@dataclass(frozen=True)
class ExtractionSettings:
    base_url: str
    model: str
    system_prompt: str
    api_key: str
    max_tokens: int
    seed: int
    use_json_mode: bool
    extra_body: dict
    timeout_seconds: float
    attempts: int
    retry_seconds: float


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open('rb') as hashed_file:
        for block in iter(lambda: hashed_file.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def utc_now():
    return datetime.now(timezone.utc)


def request_headers(api_key):
    headers = {'Content-Type': 'application/json'}
    if api_key:
        headers['Authorization'] = 'Bearer ' + api_key
    return headers


def request_body(settings, description, model_input=None):
    """Build a request from text or explicit model-facing fields, never record keys."""
    user_content = '<description>\n' + description + '\n</description>'
    if model_input is not None:
        user_content = json.dumps(model_input, ensure_ascii=False)
    body = {
        'model': settings.model,
        'messages': [{'role': 'system', 'content': settings.system_prompt},
                     {'role': 'user', 'content': user_content}],
        'temperature': 0, 'max_tokens': settings.max_tokens, 'seed': settings.seed,
    }
    if settings.use_json_mode:
        body['response_format'] = {'type': 'json_object'}
    body.update(settings.extra_body)
    return body


def read_json_reply(request, timeout_seconds, open_url):
    with open_url(request, timeout=timeout_seconds) as reply_stream:
        return json.loads(reply_stream.read())


def served_model_names(settings, open_url):
    request = Request(settings.base_url + '/models', headers=request_headers(settings.api_key))
    listing = read_json_reply(request, settings.timeout_seconds, open_url)
    names = []
    for served_model in listing['data']:
        names.append(served_model['id'])
    return names


def complete_description(description_record, settings, open_url, sleep_function):
    """Return the reply record for one description, or an error record after the last attempt."""
    description = '' if description_record.get('model_input') is not None else description_record['description']
    encoded_body = json.dumps(request_body(settings, description,
                                           description_record.get('model_input'))).encode('utf-8')
    last_error = ''
    for attempt in range(settings.attempts):
        request = Request(settings.base_url + '/chat/completions', data=encoded_body,
                          headers=request_headers(settings.api_key))
        try:
            completion = read_json_reply(request, settings.timeout_seconds, open_url)
            choice = completion['choices'][0]
            content = choice['message']['content']
            if not isinstance(content, str):
                raise ValueError('The reply has no text content')
            token_usage = completion.get('usage') or {}
            return {'cve_id': description_record['cve_id'], 'content': content,
                    'finish_reason': choice.get('finish_reason'),
                    'prompt_tokens': token_usage.get('prompt_tokens'),
                    'completion_tokens': token_usage.get('completion_tokens')}
        except HTTPError as http_error:
            last_error = f'HTTP {http_error.code}: {http_error.read()[:500]!r}'
        except (URLError, OSError, KeyError, IndexError, ValueError) as request_error:
            last_error = repr(request_error)
        if attempt + 1 < settings.attempts:
            sleep_function(settings.retry_seconds * (attempt + 1))
    return {'cve_id': description_record['cve_id'], 'error': last_error}


def iter_jsonl(path):
    """Yield records from a plain or gzip-compressed JSONL file."""
    opener = gzip.open if path.suffix == '.gz' else open
    with opener(path, 'rt') as jsonl_file:
        for line in jsonl_file:
            if line.strip():
                yield json.loads(line)


def read_jsonl(path):
    return list(iter_jsonl(path))


def parse_arguments(arguments):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-url', required=True, help='for example http://localhost:8000/v1')
    parser.add_argument('--model', required=True, help='model name as the server lists it')
    parser.add_argument('--inputs', type=Path, required=True)
    parser.add_argument('--prompt', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--concurrency', type=int, default=8)
    parser.add_argument('--max-tokens', type=int, default=700)
    parser.add_argument('--seed', type=int, default=0)
    parser.add_argument('--timeout-seconds', type=float, default=300)
    parser.add_argument('--attempts', type=int, default=4)
    parser.add_argument('--retry-seconds', type=float, default=10)
    parser.add_argument('--no-json-mode', action='store_true',
                        help='omit response_format when the server rejects it')
    parser.add_argument('--extra-body', type=json.loads, default={},
                        help='JSON object merged into every request, for server-specific options')
    parser.add_argument('--api-key-env', default='',
                        help='name of an environment variable holding the key, if the server needs one')
    return parser.parse_args(arguments)


def run_extraction(arguments, open_url, clock, sleep_function, environment):
    """Complete every input that has no stored reply yet and write the run manifest.

    Returns the number of descriptions that still have no reply.
    """
    options = parse_arguments(arguments)
    api_key = environment[options.api_key_env] if options.api_key_env else ''
    settings = ExtractionSettings(
        base_url=options.base_url.rstrip('/'), model=options.model, system_prompt=options.prompt.read_text(),
        api_key=api_key, max_tokens=options.max_tokens, seed=options.seed,
        use_json_mode=not options.no_json_mode, extra_body=options.extra_body,
        timeout_seconds=options.timeout_seconds, attempts=options.attempts, retry_seconds=options.retry_seconds)
    started_at = clock()
    served_models = served_model_names(settings, open_url)
    options.output_dir.mkdir(parents=True, exist_ok=True)
    replies_path = options.output_dir / 'outputs.jsonl'
    errors_path = options.output_dir / 'failures.jsonl'
    completed_ids = set()
    if replies_path.exists():
        for reply_record in read_jsonl(replies_path):
            completed_ids.add(reply_record['cve_id'])
    pending_records = []
    description_records = read_jsonl(options.inputs)
    for description_record in description_records:
        if description_record['cve_id'] not in completed_ids:
            pending_records.append(description_record)
    completed_now = 0
    failed_now = 0
    with replies_path.open('a') as replies_file, errors_path.open('a') as errors_file, \
            ThreadPoolExecutor(max_workers=options.concurrency) as executor:
        pending_replies = []
        for description_record in pending_records:
            pending_replies.append(executor.submit(complete_description, description_record, settings,
                                                   open_url, sleep_function))
        for finished_reply in as_completed(pending_replies):
            reply_record = finished_reply.result()
            if 'error' in reply_record:
                errors_file.write(json.dumps(reply_record) + '\n')
                errors_file.flush()
                failed_now += 1
            else:
                replies_file.write(json.dumps(reply_record) + '\n')
                replies_file.flush()
                completed_now += 1
            if (completed_now + failed_now) % 500 == 0:
                print(f'{completed_now + failed_now}/{len(pending_records)} requests finished', flush=True)
    run_manifest = {
        'started_at': started_at.isoformat(), 'finished_at': clock().isoformat(),
        'base_url': settings.base_url, 'model': settings.model, 'served_models': served_models,
        'prompt_sha256': sha256_file(options.prompt), 'inputs_sha256': sha256_file(options.inputs),
        'outputs_sha256': sha256_file(replies_path),
        'request': {'temperature': 0, 'max_tokens': settings.max_tokens, 'seed': settings.seed,
                    'json_mode': settings.use_json_mode, 'extra_body': settings.extra_body},
        'inputs': len(description_records), 'completed_before_this_run': len(completed_ids),
        'completed_in_this_run': completed_now, 'failed_in_this_run': failed_now,
    }
    (options.output_dir / 'run_manifest.json').write_text(json.dumps(run_manifest, indent=2) + '\n')
    print(f'{completed_now} replies stored, {failed_now} requests failed; see run_manifest.json', flush=True)
    return failed_now


def main():
    remaining = run_extraction(sys.argv[1:], urlopen, utc_now, sleep, os.environ)
    sys.exit(1 if remaining else 0)


if __name__ == '__main__':
    main()
