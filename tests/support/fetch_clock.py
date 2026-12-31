"""An explicit clock whose pacing advances time without waiting."""
from datetime import datetime, timedelta, timezone


class FakeClock:
    def __init__(self, timestamp=None):
        self.current_time = timestamp if timestamp is not None else datetime(2024, 1, 1, 12, tzinfo=timezone.utc)
        self.sleeps = []
        self.read_count = 0

    def __call__(self):
        self.read_count += 1
        return self.current_time

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.current_time += timedelta(seconds=seconds)
