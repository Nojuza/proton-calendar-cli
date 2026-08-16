"""
Event CRUD operations for Proton Calendar.

Handles querying, decrypting, creating, and deleting events.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from icalendar import Calendar as iCal

from .crypto import (
    CARD_CLEAR,
    CARD_ENCRYPTED,
    CARD_ENCRYPTED_AND_SIGNED,
    CARD_SIGNED,
    decrypt_event_part,
    encrypt_and_sign,
    encrypt_and_sign_rekey,
    extract_session_key,
    sign_detached,
)

logger = logging.getLogger(__name__)


@dataclass
class ProtonEvent:
    """Represents a decrypted calendar event."""
    event_id: str
    uid: str
    calendar_id: str
    summary: str = ""
    description: str = ""
    location: str = ""
    start_time: int = 0  # unix timestamp
    end_time: int = 0
    start_timezone: str = ""
    end_timezone: str = ""
    all_day: bool = False
    status: str = "CONFIRMED"
    raw_shared_signed: str = ""
    raw_shared_encrypted: str = ""

    @property
    def start_dt(self) -> datetime:
        return datetime.fromtimestamp(self.start_time, tz=timezone.utc)

    @property
    def end_dt(self) -> datetime:
        return datetime.fromtimestamp(self.end_time, tz=timezone.utc)

    def start_for_display(self, tz: ZoneInfo) -> datetime:
        """Instant to print for this event in tz.

        All-day events are DATE values stored as UTC midnight of that date.
        Converting that instant through a west-of-UTC zone (e.g. Chicago)
        shifts the calendar day back by one. Timed events still convert.
        """
        utc_dt = self.start_dt
        if self.all_day:
            d = utc_dt.date()
            return datetime(d.year, d.month, d.day, tzinfo=tz)
        return utc_dt.astimezone(tz)

    def end_for_display(self, tz: ZoneInfo) -> datetime:
        utc_dt = self.end_dt
        if self.all_day:
            d = utc_dt.date()
            return datetime(d.year, d.month, d.day, tzinfo=tz)
        return utc_dt.astimezone(tz)


def query_events(
    session,
    calendar_id: str,
    start: int,
    end: int,
    timezone_str: str = "Australia/Melbourne",
) -> list[dict]:
    """Query events from the API, with client-side date filtering.

    The Proton API ignores Start/End query params and returns all events
    paginated. We paginate through everything and filter client-side.
    """
    page_size = 100
    page = 0
    all_events = []

    while True:
        resp = session.api_request(
            f"/calendar/v1/{calendar_id}/events",
            params={
                "Start": start,
                "End": end,
                "Timezone": timezone_str,
                "PageSize": page_size,
                "Page": page,
            },
        )
        events = resp.get("Events", [])
        all_events.extend(events)

        total = resp.get("Total", 0)
        if len(all_events) >= total or not events:
            break
        page += 1

    # Client-side filter: keep events that overlap with [start, end)
    filtered = [
        ev for ev in all_events
        if ev.get("StartTime", 0) < end and ev.get("EndTime", 0) > start
    ]

    # Sort by start time
    filtered.sort(key=lambda ev: ev.get("StartTime", 0))

    return filtered


def decrypt_event(
    raw_event: dict,
    calendar_key,
    address_key,
    cal_passphrase: str,
    addr_passphrase: str,
) -> ProtonEvent:
    """Decrypt a raw event from the API into a ProtonEvent.

    For now, we focus on extracting the shared signed/encrypted parts
    which contain the core event data (summary, times, description, location).
    """
    event = ProtonEvent(
        event_id=raw_event.get("ID", ""),
        uid=raw_event.get("UID", ""),
        calendar_id=raw_event.get("CalendarID", ""),
        start_time=raw_event.get("StartTime", 0),
        end_time=raw_event.get("EndTime", 0),
        start_timezone=raw_event.get("StartTimezone", ""),
        end_timezone=raw_event.get("EndTimezone", ""),
        all_day=bool(raw_event.get("FullDay", 0)),
    )

    # Decrypt shared events (contains summary, description, location, times)
    shared_events = raw_event.get("SharedEvents", [])
    for part in shared_events:
        card_type = part.get("Type", 0)

        if card_type in (CARD_CLEAR, CARD_SIGNED):
            # Plaintext data (clear or signed) - parse iCal directly
            data = part.get("Data", "")
            if data:
                event.raw_shared_signed = data
                _parse_ical_into_event(event, data)

        elif card_type in (CARD_ENCRYPTED, CARD_ENCRYPTED_AND_SIGNED):
            # Encrypted data - need SharedKeyPacket (PKESK) + Data (SEIPD)
            shared_key_packet = raw_event.get("SharedKeyPacket", "")
            if shared_key_packet:
                try:
                    import base64 as _b64
                    key_bytes = _b64.b64decode(shared_key_packet)
                    plaintext = decrypt_event_part(
                        part, key_bytes, calendar_key, cal_passphrase
                    )
                    if plaintext:
                        event.raw_shared_encrypted = plaintext
                        _parse_ical_into_event(event, plaintext)
                except Exception as e:
                    logger.warning("Failed to decrypt shared encrypted part: %s", e)

    # Try calendar events for status/transp
    cal_events = raw_event.get("CalendarEvents", [])
    for part in cal_events:
        card_type = part.get("Type", 0)
        if card_type in (CARD_CLEAR, CARD_SIGNED):
            data = part.get("Data", "")
            if data:
                _parse_ical_into_event(event, data)
        elif card_type in (CARD_ENCRYPTED, CARD_ENCRYPTED_AND_SIGNED):
            cal_key_packet = raw_event.get("CalendarKeyPacket", "")
            if cal_key_packet:
                try:
                    import base64 as _b64
                    key_bytes = _b64.b64decode(cal_key_packet)
                    plaintext = decrypt_event_part(
                        part, key_bytes, calendar_key, cal_passphrase
                    )
                    if plaintext:
                        _parse_ical_into_event(event, plaintext)
                except Exception as e:
                    logger.warning("Failed to decrypt calendar encrypted part: %s", e)

    return event


def _parse_ical_into_event(event: ProtonEvent, ical_str: str):
    """Parse iCalendar data and populate event fields."""
    try:
        cal = iCal.from_ical(ical_str)
        for component in cal.walk():
            if component.name == "VEVENT":
                if "SUMMARY" in component:
                    event.summary = str(component.get("SUMMARY", ""))
                if "DESCRIPTION" in component:
                    event.description = str(component.get("DESCRIPTION", ""))
                if "LOCATION" in component:
                    event.location = str(component.get("LOCATION", ""))
                if "STATUS" in component:
                    event.status = str(component.get("STATUS", "CONFIRMED"))
                if "DTSTART" in component:
                    event.start_time = _ical_dt_to_unix(component.get("DTSTART").dt)
                if "DTEND" in component:
                    event.end_time = _ical_dt_to_unix(component.get("DTEND").dt)
    except Exception as e:
        logger.debug("Failed to parse iCal data: %s", e)


def _ical_dt_to_unix(dt) -> int:
    """Unix seconds for an icalendar DTSTART/DTEND value.

    VALUE=DATE is a floating calendar date. Proton stores that as UTC midnight
    of the date. Do not use naive datetime.timestamp() (local machine TZ).
    """
    if isinstance(dt, datetime):
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    return int(datetime(dt.year, dt.month, dt.day, tzinfo=timezone.utc).timestamp())


def build_event_ical(
    uid: str,
    dtstamp: str,
    dtstart: str,
    dtend: str,
    summary: str = "",
    description: str = "",
    location: str = "",
    sequence: int = 0,
) -> dict[str, str]:
    """Build iCalendar fragments for each event part.

    Returns dict with keys: shared_signed, shared_encrypted,
    calendar_signed, calendar_encrypted
    """
    # Shared Signed: uid, dtstamp, dtstart, dtend, sequence
    shared_signed = (
        f"BEGIN:VCALENDAR\r\n"
        f"BEGIN:VEVENT\r\n"
        f"UID:{uid}\r\n"
        f"DTSTAMP:{dtstamp}\r\n"
        f"DTSTART:{dtstart}\r\n"
        f"DTEND:{dtend}\r\n"
        f"SEQUENCE:{sequence}\r\n"
        f"END:VEVENT\r\n"
        f"END:VCALENDAR"
    )

    # Shared Encrypted: uid, dtstamp, created, summary, description, location
    parts = [
        f"BEGIN:VCALENDAR\r\n",
        f"BEGIN:VEVENT\r\n",
        f"UID:{uid}\r\n",
        f"DTSTAMP:{dtstamp}\r\n",
        f"CREATED:{dtstamp}\r\n",
    ]
    if summary:
        parts.append(f"SUMMARY:{summary}\r\n")
    if description:
        parts.append(f"DESCRIPTION:{description}\r\n")
    if location:
        parts.append(f"LOCATION:{location}\r\n")
    parts.append(f"END:VEVENT\r\n")
    parts.append(f"END:VCALENDAR")
    shared_encrypted = "".join(parts)

    # Calendar Signed: uid, dtstamp, status, transp
    calendar_signed = (
        f"BEGIN:VCALENDAR\r\n"
        f"BEGIN:VEVENT\r\n"
        f"UID:{uid}\r\n"
        f"DTSTAMP:{dtstamp}\r\n"
        f"STATUS:CONFIRMED\r\n"
        f"TRANSP:OPAQUE\r\n"
        f"END:VEVENT\r\n"
        f"END:VCALENDAR"
    )

    # Calendar Encrypted: uid, dtstamp, comment (empty)
    calendar_encrypted = (
        f"BEGIN:VCALENDAR\r\n"
        f"BEGIN:VEVENT\r\n"
        f"UID:{uid}\r\n"
        f"DTSTAMP:{dtstamp}\r\n"
        f"COMMENT:\r\n"
        f"END:VEVENT\r\n"
        f"END:VCALENDAR"
    )

    return {
        "shared_signed": shared_signed,
        "shared_encrypted": shared_encrypted,
        "calendar_signed": calendar_signed,
        "calendar_encrypted": calendar_encrypted,
    }


def dt_to_ical(dt: datetime) -> str:
    """Convert datetime to iCalendar format (UTC)."""
    utc = dt.astimezone(timezone.utc)
    return utc.strftime("%Y%m%dT%H%M%SZ")


def create_event(
    session,
    key_unlocker,
    calendar_id: str,
    summary: str,
    start: datetime,
    end: datetime,
    description: str = "",
    location: str = "",
) -> dict:
    """Create a new calendar event.

    This is the full flow:
    1. Build iCal fragments
    2. Sign plaintext parts with address key
    3. Encrypt+sign encrypted parts with session keys
    4. Encrypt session keys with calendar public key
    5. POST via sync endpoint
    """
    unlocked = key_unlocker.unlocked

    # Ensure calendar keys are unlocked
    if calendar_id not in unlocked.calendar_keys:
        key_unlocker.unlock_calendar(calendar_id)

    calendar_key = unlocked.calendar_keys[calendar_id]
    member_id = unlocked.member_ids.get(calendar_id, "")

    # Use the address key that matches the calendar member, not just the first one
    member_addr_id = unlocked.member_address_ids.get(calendar_id)
    if member_addr_id and member_addr_id in unlocked.address_keys:
        addr_key = unlocked.address_keys[member_addr_id]
        addr_passphrase = unlocked.address_passphrases[member_addr_id]
    else:
        addr_key = unlocked.primary_address_key
        addr_passphrase = unlocked.primary_address_passphrase

    # Generate event UID and timestamps
    event_uid = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    dtstamp = dt_to_ical(now)
    dtstart = dt_to_ical(start)
    dtend = dt_to_ical(end)

    # Build iCal fragments
    fragments = build_event_ical(
        uid=event_uid,
        dtstamp=dtstamp,
        dtstart=dtstart,
        dtend=dtend,
        summary=summary,
        description=description,
        location=location,
    )

    # Sign shared signed (plaintext + detached sig)
    shared_signed_sig = sign_detached(
        fragments["shared_signed"], addr_key, addr_passphrase
    )

    # Encrypt+sign shared encrypted (encrypt to calendar public key)
    shared_key_packet, shared_enc_data, shared_enc_sig = encrypt_and_sign(
        fragments["shared_encrypted"],
        calendar_key.pubkey,
        addr_key,
        addr_passphrase,
    )

    # Sign calendar signed
    cal_signed_sig = sign_detached(
        fragments["calendar_signed"], addr_key, addr_passphrase
    )

    # Encrypt+sign calendar encrypted (encrypt to calendar public key)
    calendar_key_packet, cal_enc_data, cal_enc_sig = encrypt_and_sign(
        fragments["calendar_encrypted"],
        calendar_key.pubkey,
        addr_key,
        addr_passphrase,
    )

    # Build the sync payload
    payload = {
        "MemberID": member_id,
        "IsImport": 0,
        "Events": [
            {
                "Overwrite": 0,
                "Event": {
                    "Permissions": 1,
                    "SharedKeyPacket": shared_key_packet,
                    "SharedEventContent": [
                        {
                            "Type": CARD_SIGNED,
                            "Data": fragments["shared_signed"],
                            "Signature": shared_signed_sig,
                        },
                        {
                            "Type": CARD_ENCRYPTED_AND_SIGNED,
                            "Data": shared_enc_data,
                            "Signature": shared_enc_sig,
                        },
                    ],
                    "CalendarKeyPacket": calendar_key_packet,
                    "CalendarEventContent": [
                        {
                            "Type": CARD_SIGNED,
                            "Data": fragments["calendar_signed"],
                            "Signature": cal_signed_sig,
                        },
                        {
                            "Type": CARD_ENCRYPTED_AND_SIGNED,
                            "Data": cal_enc_data,
                            "Signature": cal_enc_sig,
                        },
                    ],
                    "AttendeesEventContent": [],
                    "Attendees": [],
                    "Notifications": None,
                    "Color": None,
                },
            }
        ],
    }

    # PUT to sync endpoint
    resp = session.api_request(
        f"/calendar/v1/{calendar_id}/events/sync",
        jsondata=payload,
        method="put",
    )

    return resp


def get_event(session, calendar_id: str, event_id: str) -> dict:
    """Fetch a single raw event from the API."""
    return session.api_request(
        f"/calendar/v1/{calendar_id}/events/{event_id}",
    )


def update_event(
    session,
    key_unlocker,
    calendar_id: str,
    event_id: str,
    summary: str | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    description: str | None = None,
    location: str | None = None,
) -> dict:
    """Update an existing calendar event.

    Fetches the current event, merges in changes, re-encrypts, and PUTs
    via the sync endpoint. Only non-None fields are updated.

    The update payload omits SharedKeyPacket and CalendarKeyPacket —
    the server reuses the existing session keys.
    """
    unlocked = key_unlocker.unlocked

    if calendar_id not in unlocked.calendar_keys:
        key_unlocker.unlock_calendar(calendar_id)

    calendar_key = unlocked.calendar_keys[calendar_id]
    member_id = unlocked.member_ids.get(calendar_id, "")

    member_addr_id = unlocked.member_address_ids.get(calendar_id)
    if member_addr_id and member_addr_id in unlocked.address_keys:
        addr_key = unlocked.address_keys[member_addr_id]
        addr_passphrase = unlocked.address_passphrases[member_addr_id]
    else:
        addr_key = unlocked.primary_address_key
        addr_passphrase = unlocked.primary_address_passphrase

    # Fetch and decrypt current event
    raw_resp = get_event(session, calendar_id, event_id)
    raw_event = raw_resp.get("Event", raw_resp)

    current = decrypt_event(
        raw_event,
        calendar_key,
        addr_key,
        unlocked.calendar_key_passphrases[calendar_id],
        addr_passphrase,
    )

    # Merge changes
    new_summary = summary if summary is not None else current.summary
    new_description = description if description is not None else current.description
    new_location = location if location is not None else current.location
    new_start = start if start is not None else current.start_dt
    new_end = end if end is not None else current.end_dt

    # Parse current sequence from the shared signed iCal
    sequence = 0
    if current.raw_shared_signed:
        try:
            cal = iCal.from_ical(current.raw_shared_signed)
            for comp in cal.walk():
                if comp.name == "VEVENT":
                    sequence = int(comp.get("SEQUENCE", 0))
                    break
        except Exception:
            pass
    sequence += 1

    # Build new iCal fragments
    now = datetime.now(timezone.utc)
    dtstamp = dt_to_ical(now)
    dtstart = dt_to_ical(new_start)
    dtend = dt_to_ical(new_end)

    fragments = build_event_ical(
        uid=current.uid,
        dtstamp=dtstamp,
        dtstart=dtstart,
        dtend=dtend,
        summary=new_summary,
        description=new_description,
        location=new_location,
        sequence=sequence,
    )

    # Extract existing session keys from the event's key packets
    cal_passphrase = unlocked.calendar_key_passphrases[calendar_id]

    # Get existing encrypted data for session key extraction
    shared_key_pkt_b64 = raw_event.get("SharedKeyPacket", "")
    shared_data_b64 = ""
    for part in raw_event.get("SharedEvents", []):
        if part.get("Type") in (CARD_ENCRYPTED, CARD_ENCRYPTED_AND_SIGNED):
            shared_data_b64 = part.get("Data", "")
            break

    cal_key_pkt_b64 = raw_event.get("CalendarKeyPacket", "")
    cal_data_b64 = ""
    for part in raw_event.get("CalendarEvents", []):
        if part.get("Type") in (CARD_ENCRYPTED, CARD_ENCRYPTED_AND_SIGNED):
            cal_data_b64 = part.get("Data", "")
            break

    # Extract session keys from existing key packets
    shared_alg, shared_sk = extract_session_key(
        shared_key_pkt_b64, shared_data_b64, calendar_key, cal_passphrase
    )
    cal_alg, cal_sk = extract_session_key(
        cal_key_pkt_b64, cal_data_b64, calendar_key, cal_passphrase
    )

    # Sign plaintext parts
    shared_signed_sig = sign_detached(
        fragments["shared_signed"], addr_key, addr_passphrase
    )
    cal_signed_sig = sign_detached(
        fragments["calendar_signed"], addr_key, addr_passphrase
    )

    # Re-encrypt with existing session keys (no new key packets)
    shared_enc_data, shared_enc_sig = encrypt_and_sign_rekey(
        fragments["shared_encrypted"],
        calendar_key.pubkey,
        addr_key,
        addr_passphrase,
        shared_alg,
        shared_sk,
    )
    cal_enc_data, cal_enc_sig = encrypt_and_sign_rekey(
        fragments["calendar_encrypted"],
        calendar_key.pubkey,
        addr_key,
        addr_passphrase,
        cal_alg,
        cal_sk,
    )

    # Build update payload — no key packets (server reuses existing)
    payload = {
        "MemberID": member_id,
        "Events": [
            {
                "ID": event_id,
                "Event": {
                    "Permissions": 1,
                    "SharedEventContent": [
                        {
                            "Type": CARD_SIGNED,
                            "Data": fragments["shared_signed"],
                            "Signature": shared_signed_sig,
                        },
                        {
                            "Type": CARD_ENCRYPTED_AND_SIGNED,
                            "Data": shared_enc_data,
                            "Signature": shared_enc_sig,
                        },
                    ],
                    "CalendarEventContent": [
                        {
                            "Type": CARD_SIGNED,
                            "Data": fragments["calendar_signed"],
                            "Signature": cal_signed_sig,
                        },
                        {
                            "Type": CARD_ENCRYPTED_AND_SIGNED,
                            "Data": cal_enc_data,
                            "Signature": cal_enc_sig,
                        },
                    ],
                    "AttendeesEventContent": [],
                    "Attendees": [],
                    "Notifications": None,
                    "Color": None,
                },
            }
        ],
    }

    resp = session.api_request(
        f"/calendar/v1/{calendar_id}/events/sync",
        jsondata=payload,
        method="put",
    )

    return resp


def delete_event(session, calendar_id: str, event_id: str, member_id: str = "") -> dict:
    """Delete an event via the sync endpoint."""
    payload = {
        "MemberID": member_id,
        "Events": [
            {"ID": event_id},
        ],
    }
    return session.api_request(
        f"/calendar/v1/{calendar_id}/events/sync",
        jsondata=payload,
        method="put",
    )
