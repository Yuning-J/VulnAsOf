"""Annotate the blinded KEV product sheet through an injected model client."""
import csv
from functools import partial
from io import StringIO
import json
from operator import itemgetter
from pathlib import Path
import re
import sys

from experiments import model_annotation
from experiments.kev_truth_audit_units import ANNOTATOR_FIELDS, SHEET_FIELDS, TRIPLE_FIELDS
# Retain the audit module's settings and billing API for its existing callers.
from experiments.model_annotation import (CACHE_READ_TOKEN_USD, CACHE_WRITE_TOKEN_USD, INPUT_TOKEN_USD,
                                          MAX_CONTINUATIONS, MAX_RETRIES, MODEL, OUTPUT_TOKEN_USD,
                                          REQUEST_SETTINGS, SERVER_TOOL_USAGE_FIELDS, TOKEN_FIELDS,
                                          WEB_SEARCH_USD, WEB_TOOLS, add_usage, atomic_output, estimated_cost,
                                          write_json)


RECORD_TOOL_NAME = 'record_verdicts'
VERDICTS = ('yes', 'no', 'unclear')
UNIT_PROMPT_FIELDS = ('unit_id', *TRIPLE_FIELDS, 'cpe_title')
CVE_CONTEXT_FIELDS = ('description', 'reference_urls', 'cna_adp_affected_entries')
SYSTEM_PREAMBLE = (
    'You are one of several independent annotators. Judge each listed product from primary sources '
    'as described in the guide. Start with the vendor security advisory, reached through the reference '
    'URLs, then use other primary sources such as the project’s repository or security page or a '
    'distribution advisory. Consult the CVE record last. A product is affected if any version ships '
    'the vulnerable code. Judge the product as a whole, even if its CPE title names a single version. '
    'A product that only receives a mitigation, revocation or detection update without containing the '
    'vulnerable code is unaffected. An affected module does not make other modules in the suite affected. '
    'Do not rely on or cite vulnerability aggregators or third-party vulnerability databases; the CVE '
    'record is the only such source allowed, and only as the last resort. If a vendor page cannot be '
    'fetched, say so in notes and continue with the next primary source in that order. '
    'Use unclear only when no source settles the question. Cite the URL you actually read. '
    'Finish by calling record_verdicts once with a verdict for every listed unit.'
)

CSV_FIELD = re.compile(r'"[^"]*(?:""[^"]*)*"|[^,\r\n]*')


def read_sheet(text):
    """Collect allowlisted context and the serialized spans of annotation cells."""
    groups = {}
    positions = []
    unit_ids = set()
    previous_limit = csv.field_size_limit(sys.maxsize)
    try:
        with StringIO(text, newline='') as source:
            if text.startswith('\ufeff'):
                source.seek(1)
            reader = csv.reader(source, strict=True)
            fields = next(reader, [])
            if len(fields) != len(set(fields)) or not set(SHEET_FIELDS).issubset(fields):
                raise ValueError('Sheet has missing columns or a repeated header')
            context_columns = []
            for field in ('cve', *UNIT_PROMPT_FIELDS, *CVE_CONTEXT_FIELDS):
                context_columns.append((field, fields.index(field)))
            offset = source.tell()
            for values in reader:
                row_start, offset = offset, source.tell()
                if not values:
                    continue
                if len(values) != len(fields):
                    raise ValueError(f'Malformed sheet row ending at line {reader.line_num}')
                context = {}
                for field, index in context_columns:
                    context[field] = values[index]
                cve, unit_id = context['cve'], context['unit_id']
                if not cve or '/' in cve or '\\' in cve or not unit_id or unit_id in unit_ids:
                    raise ValueError(f'Invalid CVE or unit ID on sheet line {reader.line_num}')
                unit_ids.add(unit_id)
                groups.setdefault(cve, []).append(context)
                # Keep the original CSV quoting and line endings outside annotation cells.
                start = row_start
                for field in fields:
                    end = CSV_FIELD.match(text, start).end()
                    if field in ANNOTATOR_FIELDS:
                        positions.append((start, end, unit_id, field))
                    start = end + 1
    finally:
        csv.field_size_limit(previous_limit)
    return groups, positions


def user_message(cve, units):
    """Put shared context once in the payload, or retain it on each differing unit."""
    context = {}
    for field in CVE_CONTEXT_FIELDS:
        context[field] = units[0][field]
    shared = all(unit[field] == context[field] for unit in units for field in CVE_CONTEXT_FIELDS)
    payload = {'cve': cve}
    unit_fields = UNIT_PROMPT_FIELDS
    if shared:
        payload.update(context)
    else:
        unit_fields += CVE_CONTEXT_FIELDS
    prompt_units = []
    for unit in units:
        entry = {}
        for field in unit_fields:
            entry[field] = unit[field]
        prompt_units.append(entry)
    payload['units'] = prompt_units
    return {'role': 'user', 'content': json.dumps(payload, ensure_ascii=False)}


def record_tool(unit_ids):
    """Describe the strict verdict tool with the units for this request."""
    properties = {
        'unit_id': {'type': 'string', 'enum': unit_ids},
        'affected': {'type': 'string', 'enum': list(VERDICTS)},
        'evidence_url': {'type': 'string'},
        'affected_versions': {'type': 'string'},
        'notes': {'type': 'string'},
    }
    return {
        'name': RECORD_TOOL_NAME,
        'strict': True,
        'input_schema': {
            'type': 'object',
            'properties': {'verdicts': {'type': 'array', 'items': {
                'type': 'object', 'properties': properties, 'required': list(properties),
                'additionalProperties': False,
            }}},
            'required': ['verdicts'],
            'additionalProperties': False,
        },
    }


def validate_verdicts(payload, unit_ids):
    """Normalize verdict strings and require complete coverage of the requested units."""
    if not isinstance(payload, dict) or payload.keys() != {'verdicts'} or not isinstance(payload['verdicts'], list):
        raise ValueError('Provide an object with a verdicts array')
    expected = set(unit_ids)
    fields = ('unit_id', *ANNOTATOR_FIELDS)
    verdicts = {}
    for raw in payload['verdicts']:
        if not isinstance(raw, dict) or raw.keys() != set(fields):
            raise ValueError('Provide all five fields and no extra fields for each verdict')
        verdict = {}
        for field in fields:
            value = raw[field]
            if not isinstance(value, str) or (field != 'notes' and not value.strip()):
                raise ValueError(f'{field} must be a string and can be blank only for notes')
            verdict[field] = value.strip()
        unit_id = verdict.pop('unit_id')
        if unit_id not in expected or unit_id in verdicts:
            raise ValueError('Each expected unit_id must appear exactly once, with no extra IDs')
        if verdict['affected'] not in VERDICTS:
            raise ValueError('affected must be yes, no or unclear')
        if not verdict['evidence_url'].startswith(('http://', 'https://')):
            raise ValueError('evidence_url must start with http:// or https://')
        verdicts[unit_id] = verdict
    if verdicts.keys() != expected:
        raise ValueError('Provide a verdict for every expected unit_id')
    return verdicts


def converse(first_message, unit_ids, request_settings, tools, system_prompt, client, cost):
    """Require complete verdict coverage and provide feedback on invalid verdicts."""
    return model_annotation.converse(
        first_message, len(unit_ids), request_settings, tools, system_prompt, client, cost,
        record_name=RECORD_TOOL_NAME, validate=partial(validate_verdicts, unit_ids=unit_ids), retry_invalid=True,
        reminder='Call record_verdicts now with one verdict for every listed unit.')


def annotate_cve(cve, units, system_prompt, client):
    """Annotate one CVE with web search and fetch, keeping every turn and its billing metadata."""
    unit_ids = list(map(itemgetter('unit_id'), units))
    turns, verdicts, summary = converse(user_message(cve, units), unit_ids, REQUEST_SETTINGS,
                                        [*WEB_TOOLS, record_tool(unit_ids)], system_prompt, client, estimated_cost)
    return {'cve': cve, 'turns': turns, 'verdicts': verdicts, 'summary': summary}


def write_sheet(path, text, positions, verdicts):
    with atomic_output(path) as handle:
        previous = 0
        for start, end, unit_id, field in positions:
            handle.write(text[previous:start])
            value = verdicts.get(unit_id, {}).get(field, '')
            if any(character in value for character in ',"\r\n'):
                value = '"' + value.replace('"', '""') + '"'
            handle.write(value)
            previous = end
        handle.write(text[previous:])


class ProductSheet:
    def __init__(self, path, text, positions):
        self.path = path
        self.text = text
        self.positions = positions
        self.verdicts = {}

    def add(self, transcript):
        self.verdicts.update(transcript['verdicts'])

    def write(self):
        write_sheet(self.path, self.text, self.positions, self.verdicts)


def annotate(sheet_path, guide_path, destination, client, *, limit=None, max_cost_usd, resume=False, clock):
    """Annotate in first-appearance order, using completed transcripts as checkpoints."""
    destination = Path(destination)
    budget = model_annotation.check_run_options(destination, max_cost_usd, limit, resume)
    sheet = Path(sheet_path).read_bytes()
    guide = Path(guide_path).read_bytes()
    system_prompt = SYSTEM_PREAMBLE + '\n\n' + guide.decode('utf-8')
    identity = model_annotation.run_identity(sheet, guide, system_prompt, RECORD_TOOL_NAME)
    sheet_text = sheet.decode('utf-8')
    groups, positions = read_sheet(sheet_text)
    output = ProductSheet(destination / 'sheet_model.csv', sheet_text, positions)
    return model_annotation.run_annotation(
        groups, system_prompt, destination, client, identity=identity, annotate_cve=annotate_cve,
        output=output, budget=budget, limit=limit, resume=resume, clock=clock)
