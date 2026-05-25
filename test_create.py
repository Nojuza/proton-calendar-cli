#!/usr/bin/env python3
"""Test event creation against the real Proton Calendar API."""

import json
import subprocess
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from proton_calendar.auth import get_session
from proton_calendar.calendar import list_calendars
from proton_calendar.keys import KeyUnlocker
from proton_calendar.events import create_event

session = get_session()
cals = list_calendars(session)
cal_id = cals[0].id
print(f"Calendar: {cals[0].name} ({cal_id[:30]}...)")

password = subprocess.run(
    ["secret-tool", "lookup", "service", "proton-calendar-cli", "account", "proton"],
    capture_output=True, text=True
).stdout.strip()

session.unlock(password)

unlocker = KeyUnlocker(session)
unlocked = unlocker.unlock_all(password)
unlocker.unlock_calendar(cal_id)
print("Keys unlocked.")

# Create test event for tomorrow
tz = ZoneInfo("Australia/Melbourne")
start = datetime.now(tz).replace(hour=14, minute=0, second=0, microsecond=0) + timedelta(days=1)
end = start + timedelta(hours=1)
print(f"\nCreating: 'CLI Test Event'")
print(f"  {start.isoformat()} -> {end.isoformat()}")

resp = create_event(
    session, unlocker, cal_id,
    summary="CLI Test Event",
    start=start,
    end=end,
    description="Created by proton-calendar-cli",
)

code = resp.get("Responses", [{}])[0].get("Response", {}).get("Code")
if code == 1000:
    print(f"\nSuccess! Event created.")
    event_id = resp["Responses"][0]["Response"]["Event"]["ID"]
    print(f"Event ID: {event_id[:40]}...")
else:
    print(f"\nFailed:")
    print(json.dumps(resp, indent=2, default=str)[:1000])
