"""Bounded HTTP retries with explicitly injected time and request pacing."""
from datetime import timezone
from http.client import HTTPException

from vulnasof.fetch.models import Download


class FetchClient:
    def __init__(self, transport, clock, sleep):
        self.transport = transport
        self.clock = clock
        self.sleep = sleep

    def now(self):
        timestamp = self.clock()
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError('Retrieval clock must return a timezone-aware datetime')
        return timestamp.astimezone(timezone.utc)

    def get(self, url, timeout, attempts, retry_step, spacing, missing_statuses=()):
        """Return a dated download, or None for a source-declared missing status.

        Network and HTTP failures retry with linear backoff. Exhaustion raises a
        RuntimeError containing the URL. Every successful or missing request is
        followed by the source's pacing interval, including the final request.
        """
        if attempts < 1 or timeout <= 0 or retry_step < 0 or spacing < 0:
            raise ValueError('Invalid HTTP retry or pacing configuration')
        for attempt in range(attempts):
            try:
                reply = self.transport(url, {'User-Agent': 'python-research-client/0.1'}, timeout)
            except (OSError, HTTPException) as error:
                if attempt + 1 == attempts:
                    raise RuntimeError(f'Retrieval failed after {attempts} attempts: {url}') from error
                self.sleep(retry_step * (attempt + 1))
                continue
            if reply.status_code == 200:
                download = Download(reply.content, self.now())
                self.sleep(spacing)
                return download
            if reply.status_code in missing_statuses:
                self.sleep(spacing)
                return None
            if attempt + 1 == attempts:
                raise RuntimeError(f'HTTP {reply.status_code} after {attempts} attempts: {url}')
            self.sleep(retry_step * (attempt + 1))
