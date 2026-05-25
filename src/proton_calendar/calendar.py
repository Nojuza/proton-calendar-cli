"""
Calendar API operations - listing calendars, querying events.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class CalendarInfo:
    id: str
    name: str
    description: str
    color: str
    type: int  # 0 = normal, 1 = subscribed


def list_calendars(session) -> list[CalendarInfo]:
    """List all calendars for the authenticated user."""
    resp = session.api_request("/calendar/v1")
    calendars = []
    for cal in resp.get("Calendars", []):
        calendars.append(CalendarInfo(
            id=cal["ID"],
            name=cal.get("Name", "Unnamed"),
            description=cal.get("Description", ""),
            color=cal.get("Color", "#000000"),
            type=cal.get("Type", 0),
        ))
    return calendars


def get_calendar_members(session, calendar_id: str) -> list[dict]:
    """Get members of a calendar."""
    resp = session.api_request(f"/calendar/v1/{calendar_id}/members")
    return resp.get("Members", [])


def get_calendar_bootstrap(session, calendar_id: str) -> dict:
    """Get full bootstrap data for a calendar (keys, members, settings)."""
    return session.api_request(f"/calendar/v2/{calendar_id}/bootstrap")
