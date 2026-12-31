from datetime import datetime, timedelta, timezone
from http.client import IncompleteRead
import unittest

from vulnasof.fetch.client import FetchClient
from vulnasof.fetch.models import HttpReply
from support.fetch_clock import FakeClock
from support.fetch_transport import FakeTransport


class FetchClientTests(unittest.TestCase):
    def test_success_uses_generic_user_agent_and_records_time_before_pacing(self):
        clock = FakeClock()
        transport = FakeTransport([HttpReply(200, b'archive')])
        client = FetchClient(transport, clock, clock.sleep)
        retrieved_at = clock.current_time

        download = client.get('https://example.org/file', 60, 8, 15, 0.4)

        self.assertEqual(download.content, b'archive')
        self.assertEqual(download.retrieved_at, retrieved_at)
        self.assertEqual(transport.requests, [{'url': 'https://example.org/file', 'headers': {'User-Agent': 'python-research-client/0.1'}, 'timeout': 60}])
        self.assertEqual(clock.sleeps, [0.4])

    def test_transient_network_and_http_failures_retry_with_linear_backoff(self):
        clock = FakeClock()
        transport = FakeTransport([TimeoutError('timeout'), HttpReply(503, b'busy'), HttpReply(200, b'ok')])
        client = FetchClient(transport, clock, clock.sleep)

        download = client.get('https://example.org/file', 180, 6, 20, 6.5)

        self.assertEqual(download.content, b'ok')
        self.assertEqual(len(transport.requests), 3)
        self.assertEqual(clock.sleeps, [20, 40, 6.5])

    def test_http_failures_stop_after_the_bound_and_name_the_url(self):
        clock = FakeClock()
        transport = FakeTransport([HttpReply(429, b'busy'), HttpReply(429, b'busy'), HttpReply(429, b'busy')])
        client = FetchClient(transport, clock, clock.sleep)

        with self.assertRaisesRegex(RuntimeError, 'HTTP 429 after 3 attempts: https://example.org/file'):
            client.get('https://example.org/file', 60, 3, 15, 0.4)

        self.assertEqual(len(transport.requests), 3)
        self.assertEqual(clock.sleeps, [15, 30])

    def test_incomplete_http_bodies_are_retried(self):
        clock = FakeClock()
        transport = FakeTransport([IncompleteRead(b'partial', 10), HttpReply(200, b'complete')])
        client = FetchClient(transport, clock, clock.sleep)

        download = client.get('https://example.org/file', 60, 2, 15, 0.4)

        self.assertEqual(download.content, b'complete')
        self.assertEqual(clock.sleeps, [15, 0.4])

    def test_missing_file_is_not_retried_and_still_observes_pacing(self):
        clock = FakeClock()
        transport = FakeTransport([HttpReply(404, b'missing')])
        client = FetchClient(transport, clock, clock.sleep)

        download = client.get('https://example.org/file', 60, 8, 15, 0.4, missing_statuses=(403, 404))

        self.assertIsNone(download)
        self.assertEqual(len(transport.requests), 1)
        self.assertEqual(clock.sleeps, [0.4])

    def test_network_failures_stop_after_the_bound_and_name_the_url(self):
        clock = FakeClock()
        transport = FakeTransport([ConnectionError('offline'), ConnectionError('offline')])
        client = FetchClient(transport, clock, clock.sleep)

        with self.assertRaisesRegex(RuntimeError, 'after 2 attempts: https://example.org/file'):
            client.get('https://example.org/file', 60, 2, 15, 0.4)

        self.assertEqual(len(transport.requests), 2)

    def test_clock_is_normalized_to_utc(self):
        clock = FakeClock(datetime(2024, 1, 2, 1, tzinfo=timezone(timedelta(hours=2))))
        client = FetchClient(FakeTransport([]), clock, clock.sleep)

        timestamp = client.now()

        self.assertEqual(timestamp.date().isoformat(), '2024-01-01')
        self.assertEqual(timestamp.utcoffset(), timedelta(0))

    def test_naive_clock_is_rejected(self):
        clock = FakeClock(datetime(2024, 1, 1))
        client = FetchClient(FakeTransport([]), clock, clock.sleep)

        with self.assertRaisesRegex(ValueError, 'timezone-aware'):
            client.now()
