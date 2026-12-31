"""A stand-in for an OpenAI-compatible model server, used through the `open_url` seam."""
import json
import threading
from urllib.error import URLError


class FakeReply:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, exception_type, exception, traceback):
        return False

    def read(self):
        return json.dumps(self.body).encode('utf-8')


class FakeModelServer:
    """Lists one model and answers every completion with the same text.

    The first `refusals` completion requests fail with a connection error.
    """

    def __init__(self, reply_text, refusals=0):
        self.reply_text = reply_text
        self.refusals_left = refusals
        self.completion_requests = []
        self.lock = threading.Lock()

    def open_url(self, request, timeout):
        if request.full_url.endswith('/models'):
            return FakeReply({'data': [{'id': 'local-model'}]})
        with self.lock:
            if self.refusals_left > 0:
                self.refusals_left -= 1
                raise URLError('connection refused')
            self.completion_requests.append(json.loads(request.data))
        return FakeReply({'choices': [{'message': {'content': self.reply_text}, 'finish_reason': 'stop'}],
                          'usage': {'prompt_tokens': 10, 'completion_tokens': 5}})
