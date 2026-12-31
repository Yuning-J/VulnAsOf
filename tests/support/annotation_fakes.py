"""Fakes for the KEV audit model annotators: SDK-shaped messages, a scripted client, a clock."""
from datetime import datetime, timedelta, timezone


START = datetime(2026, 11, 29, tzinfo=timezone.utc)
RETRIEVED_AT = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)
FIELDS = ('unit_id', 'cve', 'part', 'vendor', 'product', 'cpe_title', 'description', 'reference_urls',
          'cna_adp_affected_entries', 'affected', 'evidence_url', 'affected_versions', 'notes', 'other')


class FakeBlock:
    def __init__(self, data):
        self.data = data

    def to_dict(self, *, mode='python'):
        return self.data


class FakeMessage:
    def __init__(self, stop_reason, *, content=(), usage=None, model='fake-served-model', request_id='req-default'):
        self.stop_reason = stop_reason
        self.model = model
        self._request_id = request_id
        self.content = list(map(FakeBlock, content))
        self.usage = usage or {}

    def to_dict(self, *, mode='python'):
        """Like the SDK, return timestamps as datetimes unless JSON mode is requested."""
        content = []
        for block in self.content:
            content.append(block.to_dict(mode=mode))
        retrieved_at = RETRIEVED_AT.isoformat() if mode == 'json' else RETRIEVED_AT
        return {'stop_reason': self.stop_reason, 'model': self.model, 'content': content, 'usage': self.usage,
                'retrieved_at': retrieved_at}


class FakeClient:
    sdk_version = 'fake'

    def __init__(self, *messages):
        self.messages = iter(messages)
        self.requests = []

    def request(self, **parameters):
        self.requests.append(parameters)
        message = next(self.messages)
        if isinstance(message, BaseException):
            raise message
        return message


class FakeClock:
    def __init__(self):
        self.now = START

    def __call__(self):
        current = self.now
        self.now += timedelta(seconds=1)
        return current


def verdict(unit_id, **overrides):
    return {'unit_id': unit_id, 'affected': '  yes ', 'evidence_url': ' https://vendor.test/advisory ',
            'affected_versions': ' 1.0 ', 'notes': '  ', **overrides}


def tool_reply(*verdicts, usage=None, model='fake-served-model', request_id='req-tool'):
    call = {'type': 'tool_use', 'name': 'record_verdicts', 'id': 'tool-verdicts', 'input': {'verdicts': list(verdicts)}}
    return FakeMessage('tool_use', content=[call], usage=usage, model=model, request_id=request_id)


def fixture_row(unit_id, cve, *, description='Product advisory, including cafés\nAdditional detail.', affected='[]'):
    return (unit_id, cve, 'a', 'Véndor, Inc.', f'product {unit_id}', f'Product "{unit_id}"', description,
            '["https://vendor.test/advisory"]', affected, '', '', '', '', 'key tier in_nvd_truth admitted')
