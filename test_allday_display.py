"""All-day events must keep their UTC calendar date west of UTC."""

from __future__ import annotations

import unittest
from datetime import date, datetime, timezone
from zoneinfo import ZoneInfo

from proton_calendar.events import ProtonEvent, _ical_dt_to_unix


CHICAGO = ZoneInfo("America/Chicago")
TOKYO = ZoneInfo("Asia/Tokyo")


def _utc_midnight(y: int, m: int, d: int) -> int:
    return int(datetime(y, m, d, tzinfo=timezone.utc).timestamp())


class AllDayDisplayTests(unittest.TestCase):
    def test_all_day_west_of_utc_does_not_shift_back(self):
        ev = ProtonEvent(
            event_id="n1",
            uid="u1",
            calendar_id="c1",
            summary="Notes for the day",
            start_time=_utc_midnight(2026, 8, 16),
            end_time=_utc_midnight(2026, 8, 17),
            all_day=True,
        )
        # The old astimezone() path labels this Saturday in Chicago.
        self.assertEqual(ev.start_dt.astimezone(CHICAGO).strftime("%a %d %b"), "Sat 15 Aug")
        shown = ev.start_for_display(CHICAGO)
        self.assertEqual(shown.strftime("%a %d %b"), "Sun 16 Aug")
        self.assertEqual(shown.date(), date(2026, 8, 16))

    def test_timed_event_still_converts_to_local(self):
        start = int(datetime(2026, 8, 16, 15, 0, tzinfo=timezone.utc).timestamp())
        ev = ProtonEvent(
            event_id="t1",
            uid="u2",
            calendar_id="c1",
            summary="Call",
            start_time=start,
            end_time=start + 3600,
            all_day=False,
        )
        shown = ev.start_for_display(CHICAGO)
        self.assertEqual(shown.strftime("%a %d %b %H:%M"), "Sun 16 Aug 10:00")

    def test_all_day_east_of_utc_keeps_same_date(self):
        ev = ProtonEvent(
            event_id="n2",
            uid="u3",
            calendar_id="c1",
            summary="Tokyo notes",
            start_time=_utc_midnight(2026, 8, 16),
            end_time=_utc_midnight(2026, 8, 17),
            all_day=True,
        )
        self.assertEqual(ev.start_for_display(TOKYO).date(), date(2026, 8, 16))

    def test_ical_date_is_utc_midnight_not_local_naive(self):
        unix = _ical_dt_to_unix(date(2026, 8, 16))
        self.assertEqual(unix, _utc_midnight(2026, 8, 16))


if __name__ == "__main__":
    unittest.main()
