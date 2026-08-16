"""
CLI interface for Proton Calendar.

Usage:
  proton-cal login               - Authenticate and save session
  proton-cal logout              - Clear saved session
  proton-cal calendars           - List calendars
  proton-cal events [--days N]   - List upcoming events
  proton-cal create "Title" --start "2026-04-25 09:00" --end "2026-04-25 10:00"
  proton-cal delete <event-id>   - Delete an event
"""

from __future__ import annotations

import getpass
import logging
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import click

from .auth import ProtonSession, clear_session, get_session, interactive_login

DEFAULT_CALENDAR_INDEX = 0


def _resolve_calendar(session, cal_id: str | None) -> str:
    """Resolve calendar ID from explicit ID or default index."""
    if cal_id:
        return cal_id
    from .calendar import list_calendars
    cals = list_calendars(session)
    if not cals:
        click.echo("No calendars found.", err=True)
        sys.exit(1)
    idx = min(DEFAULT_CALENDAR_INDEX, len(cals) - 1)
    click.echo(f"Using calendar: {cals[idx].name}")
    return cals[idx].id


def _get_password() -> str:
    """Get password from gnome-keyring, falling back to interactive prompt."""
    try:
        result = subprocess.run(
            ["secret-tool", "lookup", "service", "proton-calendar-cli", "account", "proton"],
            capture_output=True, text=True, timeout=5,
        )
        if result.stdout.strip():
            return result.stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    return getpass.getpass("Password: ")

# Configure logging
logging.basicConfig(
    level=logging.WARNING,
    format="%(levelname)s: %(message)s",
)


@click.group()
@click.option("-v", "--verbose", is_flag=True, help="Enable debug logging")
def cli(verbose: bool):
    """Proton Calendar CLI - read and create events via the Proton API."""
    if verbose:
        logging.getLogger("proton_calendar").setLevel(logging.DEBUG)


@cli.command()
def login():
    """Authenticate with Proton and save session."""
    try:
        session = interactive_login()
        click.echo("Logged in successfully.")
    except SystemExit as e:
        click.echo(str(e), err=True)
        sys.exit(1)
    except Exception as e:
        click.echo(f"Login failed: {e}", err=True)
        sys.exit(1)


@cli.command()
def logout():
    """Clear saved session."""
    clear_session()
    click.echo("Session cleared.")


@cli.command()
def calendars():
    """List all calendars."""
    session = get_session()
    from .calendar import list_calendars

    cals = list_calendars(session)
    if not cals:
        click.echo("No calendars found.")
        return

    for cal in cals:
        type_str = "subscribed" if cal.type == 1 else "normal"
        click.echo(f"  {cal.color} {cal.name} ({type_str})")
        click.echo(f"    ID: {cal.id}")
        if cal.description:
            click.echo(f"    {cal.description}")


@cli.command()
@click.option("--days", default=7, help="Number of days to look ahead")
@click.option("--calendar", "cal_id", default=None, help="Calendar ID (default: first)")
@click.option(
    "--tz",
    "timezone_str",
    default="Australia/Melbourne",
    help="Timezone for queries",
)
def events(days: int, cal_id: str | None, timezone_str: str):
    """List upcoming events."""
    from .events import decrypt_event, query_events
    from .keys import KeyUnlocker

    session = get_session()
    cal_id = _resolve_calendar(session, cal_id)

    # Unlock session + keys for decryption
    password = _get_password()
    try:
        session.unlock(password)
    except Exception as e:
        click.echo(f"Session unlock failed: {e}", err=True)

    unlocker = KeyUnlocker(session)
    try:
        unlocker.unlock_all(password)
        unlocker.unlock_calendar(cal_id)
    except Exception as e:
        click.echo(f"Key unlocking failed: {e}", err=True)
        click.echo("Showing events without decryption...", err=True)
        unlocker = None

    unlocked = unlocker.unlocked if unlocker else None

    # Query events
    now = datetime.now(timezone.utc)
    start_ts = int(now.timestamp())
    end_ts = int((now + timedelta(days=days)).timestamp())

    raw_events = query_events(session, cal_id, start_ts, end_ts, timezone_str)

    if not raw_events:
        click.echo("No upcoming events.")
        return

    click.echo(f"\nEvents in next {days} days:")
    click.echo("-" * 50)

    # Use the address key that matches the calendar member
    if unlocked:
        member_addr_id = unlocked.member_address_ids.get(cal_id)
        if member_addr_id and member_addr_id in unlocked.address_keys:
            addr_key = unlocked.address_keys[member_addr_id]
            addr_pass = unlocked.address_passphrases[member_addr_id]
        else:
            addr_key = unlocked.primary_address_key
            addr_pass = unlocked.primary_address_passphrase

    for raw in raw_events:
        if unlocked and cal_id in unlocked.calendar_keys:
            try:
                event = decrypt_event(
                    raw,
                    unlocked.calendar_keys[cal_id],
                    addr_key,
                    unlocked.calendar_key_passphrases[cal_id],
                    addr_pass,
                )
                summary = event.summary or "(no title)"
                location = f"  📍 {event.location}" if event.location else ""
                desc = f"  {event.description}" if event.description else ""

                from zoneinfo import ZoneInfo
                tz = ZoneInfo(timezone_str)
                start_dt = event.start_for_display(tz)
                end_dt = event.end_for_display(tz)

                if event.all_day:
                    click.echo(f"  {start_dt.strftime('%Y-%m-%d')} (all day)  {summary}{location}")
                else:
                    click.echo(
                        f"  {start_dt.strftime('%Y-%m-%d %H:%M')} - "
                        f"{end_dt.strftime('%H:%M')}  "
                        f"{summary}{location}"
                    )
                if desc:
                    click.echo(f"    {desc}")
                click.echo(f"    ID: {event.event_id}")
            except Exception as e:
                click.echo(f"  (decrypt error: {e})")
                click.echo(f"    ID: {raw.get('ID', '')}")
        else:
            # Fallback: no decryption
            start_time = raw.get("StartTime", 0)
            end_time = raw.get("EndTime", 0)
            start_dt = datetime.fromtimestamp(start_time, tz=timezone.utc)
            end_dt = datetime.fromtimestamp(end_time, tz=timezone.utc)
            if raw.get("FullDay"):
                click.echo(f"  {start_dt.strftime('%Y-%m-%d')} (all day)  (encrypted)")
            else:
                click.echo(
                    f"  {start_dt.strftime('%Y-%m-%d %H:%M')} - "
                    f"{end_dt.strftime('%H:%M')}  (encrypted)"
                )
            click.echo(f"    ID: {raw.get('ID', '')}")

    click.echo()


@cli.command()
@click.argument("summary")
@click.option("--start", required=True, help="Start time (YYYY-MM-DD HH:MM)")
@click.option("--end", required=True, help="End time (YYYY-MM-DD HH:MM)")
@click.option("--description", default="", help="Event description")
@click.option("--location", default="", help="Event location")
@click.option("--calendar", "cal_id", default=None, help="Calendar ID")
@click.option(
    "--tz",
    "timezone_str",
    default="Australia/Melbourne",
    help="Timezone for the event times",
)
def create(
    summary: str,
    start: str,
    end: str,
    description: str,
    location: str,
    cal_id: str | None,
    timezone_str: str,
):
    """Create a new calendar event."""
    from .events import create_event
    from .keys import KeyUnlocker

    session = get_session()

    # Parse times
    try:
        from zoneinfo import ZoneInfo

        tz = ZoneInfo(timezone_str)
        start_dt = datetime.strptime(start, "%Y-%m-%d %H:%M").replace(tzinfo=tz)
        end_dt = datetime.strptime(end, "%Y-%m-%d %H:%M").replace(tzinfo=tz)
    except ValueError as e:
        click.echo(f"Invalid date format: {e}", err=True)
        click.echo("Expected format: YYYY-MM-DD HH:MM", err=True)
        sys.exit(1)

    cal_id = _resolve_calendar(session, cal_id)

    password = _get_password()

    # Unlock session (get locked scope for key material access)
    click.echo("Unlocking session...")
    try:
        session.unlock(password)
    except Exception as e:
        click.echo(f"Session unlock failed: {e}", err=True)
        sys.exit(1)

    # Unlock keys
    click.echo("Unlocking keys...")
    unlocker = KeyUnlocker(session)
    try:
        unlocker.unlock_all(password)
        unlocker.unlock_calendar(cal_id)
    except Exception as e:
        click.echo(f"Key unlocking failed: {e}", err=True)
        sys.exit(1)

    # Store password on session for later use
    session._password = password

    # Create event
    click.echo(f"Creating event: {summary}")
    click.echo(f"  {start_dt.isoformat()} -> {end_dt.isoformat()}")

    try:
        resp = create_event(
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
            click.echo(f"Event created successfully!")
            click.echo(f"  Event ID: {event.get('ID', 'unknown')}")
        else:
            click.echo(f"Event creation response: {resp}", err=True)

    except Exception as e:
        click.echo(f"Failed to create event: {e}", err=True)
        sys.exit(1)


@cli.command()
@click.argument("event_id")
@click.option("--calendar", "cal_id", default=None, help="Calendar ID (default: first)")
def delete(event_id: str, cal_id: str | None):
    """Delete a calendar event."""
    from .events import delete_event
    from .keys import KeyUnlocker

    session = get_session()
    cal_id = _resolve_calendar(session, cal_id)

    # Need to unlock to get member ID
    password = _get_password()
    session.unlock(password)
    unlocker = KeyUnlocker(session)
    unlocker.unlock_all(password)
    unlocker.unlock_calendar(cal_id)
    member_id = unlocker.unlocked.member_ids.get(cal_id, "")

    try:
        resp = delete_event(session, cal_id, event_id, member_id)
        if resp.get("Code") == 1001:
            click.echo("Event deleted.")
        else:
            click.echo(f"Delete failed: {resp}", err=True)
    except Exception as e:
        click.echo(f"Failed to delete event: {e}", err=True)
        sys.exit(1)


@cli.command()
@click.argument("event_id")
@click.option("--summary", default=None, help="New event title")
@click.option("--start", default=None, help="New start time (YYYY-MM-DD HH:MM)")
@click.option("--end", default=None, help="New end time (YYYY-MM-DD HH:MM)")
@click.option("--description", default=None, help="New description")
@click.option("--location", default=None, help="New location")
@click.option("--calendar", "cal_id", default=None, help="Calendar ID")
@click.option(
    "--tz",
    "timezone_str",
    default="Australia/Melbourne",
    help="Timezone for the event times",
)
def update(
    event_id: str,
    summary: str | None,
    start: str | None,
    end: str | None,
    description: str | None,
    location: str | None,
    cal_id: str | None,
    timezone_str: str,
):
    """Update an existing calendar event. Only specified fields are changed."""
    from .events import update_event
    from .keys import KeyUnlocker

    session = get_session()
    cal_id = _resolve_calendar(session, cal_id)

    # Parse times if provided
    start_dt = None
    end_dt = None
    if start or end:
        from zoneinfo import ZoneInfo
        tz = ZoneInfo(timezone_str)
        try:
            if start:
                start_dt = datetime.strptime(start, "%Y-%m-%d %H:%M").replace(tzinfo=tz)
            if end:
                end_dt = datetime.strptime(end, "%Y-%m-%d %H:%M").replace(tzinfo=tz)
        except ValueError as e:
            click.echo(f"Invalid date format: {e}", err=True)
            sys.exit(1)

    password = _get_password()
    session.unlock(password)
    session._password = password

    unlocker = KeyUnlocker(session)
    unlocker.unlock_all(password)
    unlocker.unlock_calendar(cal_id)

    try:
        resp = update_event(
            session,
            unlocker,
            cal_id,
            event_id,
            summary=summary,
            start=start_dt,
            end=end_dt,
            description=description,
            location=location,
        )
        responses = resp.get("Responses", [])
        if responses and responses[0].get("Response", {}).get("Code") == 1000:
            click.echo("Event updated successfully.")
        else:
            click.echo(f"Update response: {resp}", err=True)
    except Exception as e:
        click.echo(f"Failed to update event: {e}", err=True)
        sys.exit(1)


def main():
    cli()


if __name__ == "__main__":
    main()
