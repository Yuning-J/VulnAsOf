"""Restrict a replay's start without rebuilding its dated signal release."""


class ReplayWindow:
    """Share signals/catalogue while starting queues and inflow at first_day.

    Engines use manifest.first_day to exclude older publications and to start
    capacity at zero. Signal dates, catalogue column numbers and the release
    digest remain those of the shared, verified release.
    """

    def __init__(self, reader, first_day):
        if not reader.manifest['first_day'] <= first_day <= reader.manifest['last_day']:
            raise ValueError('Replay start is outside the shared release')
        self.reader = reader
        self.manifest = dict(reader.manifest, first_day=first_day)
        self.catalog = reader.catalog
        self.digest = reader.digest

    def reset(self):
        self.reader.reset()

    def view(self, day):
        if not self.manifest['first_day'] <= day <= self.manifest['last_day']:
            raise ValueError('Decision day is outside the replay window')
        return self.reader.view(day)
