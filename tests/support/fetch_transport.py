"""Deterministic HTTP replies without sockets or live services."""
from collections import deque


class FakeTransport:
    def __init__(self, replies, before_request=None):
        self.replies = deque(replies)
        self.requests = []
        self.before_request = before_request

    def __call__(self, url, headers, timeout):
        self.requests.append({'url': url, 'headers': dict(headers), 'timeout': timeout})
        if self.before_request is not None:
            self.before_request()
        if not self.replies:
            raise AssertionError(f'Unexpected request: {url}')
        reply_or_error = self.replies.popleft()
        if isinstance(reply_or_error, BaseException):
            raise reply_or_error
        return reply_or_error
