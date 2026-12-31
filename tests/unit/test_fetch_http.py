import io
import unittest
from unittest.mock import Mock
from urllib.error import HTTPError

from vulnasof.fetch.http import get_http_reply


class FetchHttpTests(unittest.TestCase):
    def test_http_adapter_preserves_request_headers_timeout_status_and_body(self):
        stream = io.BytesIO(b'archive')
        stream.status = 200
        open_url = Mock(return_value=stream)

        reply = get_http_reply('https://example.org/file', {'User-Agent': 'python-research-client/0.1'}, 60, open_url)

        self.assertEqual(reply.status_code, 200)
        self.assertEqual(reply.content, b'archive')
        request = open_url.call_args.args[0]
        self.assertEqual(request.full_url, 'https://example.org/file')
        self.assertEqual(request.get_header('User-agent'), 'python-research-client/0.1')
        self.assertEqual(open_url.call_args.kwargs, {'timeout': 60})
        self.assertTrue(stream.closed)

    def test_http_status_errors_are_returned_for_the_retry_policy(self):
        error = HTTPError('https://example.org/file', 429, 'busy', {}, io.BytesIO(b'busy'))
        open_url = Mock(side_effect=error)

        reply = get_http_reply('https://example.org/file', {'User-Agent': 'python-research-client/0.1'}, 60, open_url)

        self.assertEqual(reply.status_code, 429)
        self.assertEqual(reply.content, b'busy')
