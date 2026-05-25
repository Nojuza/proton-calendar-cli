"""
MCP server for Proton Calendar.

Exposes calendar tools (list, create, delete events) over stdio
so Claude Code can interact with Proton Calendar natively.
"""

from __future__ import annotations

import logging
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from mcp.server.fastmcp import FastMCP

# All debug output to stderr — stdout is MCP transport
logging.basicConfig(
    level=logging.WARNING,
    format="%(levelname)s: %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger(__name__)

mcp = FastMCP("proton-calendar")

# Lazy-initialised state
_session = None
_unlocker = None
_password = None

DEFAULT_TZ = "Australia/Melbourne"
DEFAULT_CALENDAR_INDEX = 0


def _get_password() -> str:
    global _password
    if _password:
        return _password
    result = subprocess.run(
        ["secret-tool", "lookup", "service", "proton-calendar-cli", "account", "proton"],
        capture_output=True, text=True, timeout=5,
    )
    if not result.stdout.strip():
        raise RuntimeError("No password found in gnome-keyring for proton-calendar-cli")
    _password = result.stdout.strip()
    return _password


def _get_session():
    """Get an authenticated + unlocked session, lazily initialised."""
    global _session, _unlocker

    if _session is not None:
        return _session, _unlocker

    from .auth import ProtonSession
    from .keys import KeyUnlocker

    password = _get_password()

    session = ProtonSession()
    if not session.restore():
        raise RuntimeError(
            "No saved Proton session. Run `proton-cal login` first."
        )

    # Verify session is alive
    try:
        session.api_request("/core/v4/users")
    except Exception:
        raise RuntimeError(
            "Proton session expired. Run `proton-cal login` to re-authenticate."
        )

    # Unlock session scope (required for key material)
    session.unlock(password)
    session._password = password

    # Unlock keys
    unlocker = KeyUnlocker(session)
    unlocker.unlock_all(password)

    _session = session
    _unlocker = unlocker
    return session, unlocker


def _get_calendar_id(session, unlocker, index: int = DEFAULT_CALENDAR_INDEX) -> str:
    """Get calendar ID by index and ensure its keys are unlocked."""
    from .calendar import list_calendars

    cals = list_calendars(session)
    if not cals:
        raise RuntimeError("No calendars found on this account.")
    if index >= len(cals):
        raise RuntimeError(
            f"Calendar index {index} out of range (have {len(cals)} calendars)."
        )
    cal_id = cals[index].id
    unlocker.unlock_calendar(cal_id)
    return cal_id


@mcp.tool()
def list_calendars() -> str:
    """List all Proton calendars on this account."""
    session, _ = _get_session()
    from .calendar import list_calendars as _list_cals

    cals = _list_cals(session)
    if not cals:
        return "No calendars found."

    lines = []
    for i, cal in enumerate(cals):
        kind = "subscribed" if cal.type == 1 else "normal"
        lines.append(f"[{i}] {cal.name} ({kind})")
        lines.append(f"    ID: {cal.id}")
    return "\n".join(lines)


@mcp.tool()
def list_events(days: int = 7) -> str:
    """List upcoming calendar events for the next N days.

    Uses the first calendar by default. Times shown in the default timezone.
    """
    session, unlocker = _get_session()
    cal_id = _get_calendar_id(session, unlocker)

    from .events import decrypt_event, query_events

    unlocked = unlocker.unlocked
    tz = ZoneInfo(DEFAULT_TZ)

    now = datetime.now(timezone.utc)
    start_ts = int(now.timestamp())
    end_ts = int((now + timedelta(days=days)).timestamp())

    raw_events = query_events(session, cal_id, start_ts, end_ts, DEFAULT_TZ)
    if not raw_events:
        return f"No events in the next {days} days."

    lines = [f"Events in the next {days} days:\n"]
    # Use the address key that matches the calendar member
    member_addr_id = unlocked.member_address_ids.get(cal_id)
    if member_addr_id and member_addr_id in unlocked.address_keys:
        addr_key = unlocked.address_keys[member_addr_id]
        addr_pass = unlocked.address_passphrases[member_addr_id]
    else:
        addr_key = unlocked.primary_address_key
        addr_pass = unlocked.primary_address_passphrase

    for raw in raw_events:
        try:
            event = decrypt_event(
                raw,
                unlocked.calendar_keys[cal_id],
                addr_key,
                unlocked.calendar_key_passphrases[cal_id],
                addr_pass,
            )
            summary = event.summary or "(no title)"
            start_dt = event.start_dt.astimezone(tz)
            end_dt = event.end_dt.astimezone(tz)

            if event.all_day:
                time_str = f"{start_dt.strftime('%a %d %b')} (all day)"
            else:
                time_str = (
                    f"{start_dt.strftime('%a %d %b %H:%M')}"
                    f" - {end_dt.strftime('%H:%M')}"
                )

            line = f"- {time_str}  {summary}"
            if event.location:
                line += f"  [{event.location}]"
            if event.description:
                line += f"\n  {event.description}"
            line += f"\n  ID: {event.event_id}"
            lines.append(line)
        except Exception as e:
            event_id = raw.get("ID", "unknown")
            lines.append(f"- (decrypt error for {event_id}: {e})")

    return "\n".join(lines)


@mcp.tool()
def create_event(
    summary: str,
    start: str,
    end: str,
    description: str = "",
    location: str = "",
) -> str:
    """Create a calendar event on the default calendar.

    Args:
        summary: Event title
        start: Start time in "YYYY-MM-DD HH:MM" format (in DEFAULT_TZ)
        end: End time in "YYYY-MM-DD HH:MM" format (in DEFAULT_TZ)
        description: Optional event description
        location: Optional event location
    """
    session, unlocker = _get_session()
    cal_id = _get_calendar_id(session, unlocker)

    from .events import create_event as _create

    tz = ZoneInfo(DEFAULT_TZ)
    try:
        start_dt = datetime.strptime(start, "%Y-%m-%d %H:%M").replace(tzinfo=tz)
        end_dt = datetime.strptime(end, "%Y-%m-%d %H:%M").replace(tzinfo=tz)
    except ValueError as e:
        return f"Invalid date format: {e}. Expected YYYY-MM-DD HH:MM"

    resp = _create(
        session,
        unlocker,
        cal_id,
        summary=summary,
        start=start_dt,
        end=end_dt,
        description=description,
        location=location,
    )

    responses = resp.get("Responses", [])
    if responses and responses[0].get("Response", {}).get("Code") == 1000:
        event = responses[0]["Response"].get("Event", {})
        event_id = event.get("ID", "unknown")
        return (
            f"Event created: {summary}\n"
            f"  {start_dt.strftime('%a %d %b %H:%M')} - {end_dt.strftime('%H:%M')}\n"
            f"  ID: {event_id}"
        )
    else:
        return f"Event creation failed. API response: {resp}"


@mcp.tool()
def delete_event(event_id: str) -> str:
    """Delete a calendar event by its ID.

    Args:
        event_id: The event ID (get from list_events)
    """
    session, unlocker = _get_session()
    cal_id = _get_calendar_id(session, unlocker)

    from .events import delete_event as _delete

    member_id = unlocker.unlocked.member_ids.get(cal_id, "")

    resp = _delete(session, cal_id, event_id, member_id)
    if resp.get("Code") == 1001:
        return f"Event {event_id} deleted."
    else:
        return f"Delete may have failed. API response: {resp}"


@mcp.tool()
def update_event(
    event_id: str,
    summary: str = "",
    start: str = "",
    end: str = "",
    description: str = "",
    location: str = "",
) -> str:
    """Update an existing calendar event. Only non-empty fields are changed.

    Args:
        event_id: The event ID (get from list_events)
        summary: New event title (leave empty to keep current)
        start: New start time in "YYYY-MM-DD HH:MM" format (in DEFAULT_TZ)
        end: New end time in "YYYY-MM-DD HH:MM" format (in DEFAULT_TZ)
        description: New description (leave empty to keep current)
        location: New location (leave empty to keep current)
    """
    session, unlocker = _get_session()
    cal_id = _get_calendar_id(session, unlocker)

    from .events import update_event as _update

    tz = ZoneInfo(DEFAULT_TZ)

    start_dt = None
    end_dt = None
    if start:
        try:
            start_dt = datetime.strptime(start, "%Y-%m-%d %H:%M").replace(tzinfo=tz)
        except ValueError as e:
            return f"Invalid start date format: {e}. Expected YYYY-MM-DD HH:MM"
    if end:
        try:
            end_dt = datetime.strptime(end, "%Y-%m-%d %H:%M").replace(tzinfo=tz)
        except ValueError as e:
            return f"Invalid end date format: {e}. Expected YYYY-MM-DD HH:MM"

    resp = _update(
        session,
        unlocker,
        cal_id,
        event_id,
        summary=summary or None,
        start=start_dt,
        end=end_dt,
        description=description or None,
        location=location or None,
    )

    responses = resp.get("Responses", [])
    if responses and responses[0].get("Response", {}).get("Code") == 1000:
        return f"Event {event_id} updated."
    else:
        return f"Update may have failed. API response: {resp}"


def main():
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
