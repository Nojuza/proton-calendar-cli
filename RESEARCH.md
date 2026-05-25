# Proton Calendar CLI - Technical Research

## Goal
Python CLI tool for reading and creating events on Proton Calendar via their internal API. No official API exists — this reverse-engineers the web app's endpoints.

Proton Calendar uses end-to-end encryption, so all event data must be encrypted client-side before POSTing. This is the hard part.

## Architecture Overview

```
User Password
  -> SRP auth -> Session (UID + AccessToken)
  -> Key salt -> Salted passphrase
    -> User Private Key (PGP ECC Curve25519)
      -> Address Private Key
        -> Calendar Passphrase (encrypted blob)
          -> Calendar Private Key
            -> Event session keys (AES-256)
```

## Authentication (SRP-6a)

**Base API URL:** `https://mail.proton.me/api`

Proton uses custom SRP with **PMHash** — four concatenated SHA-512 digests with suffixes `\x00` through `\x03`, producing 2048-bit output.

### Auth sequence:

1. **Get auth info:**
   ```
   POST /auth/v4/info
   Body: {"Username": "<email>"}
   Response: {Version, Modulus, ServerEphemeral, Salt, SRPSession, 2FA: {Enabled}}
   ```

2. **Verify modulus** — PGP signed cleartext, verify against hardcoded Proton SRP modulus public key (fingerprint `248097092b458509c508dac0350585c4e9518f26`).

3. **SRP challenge/response:**
   - Password derivation (version 3/4): `bcrypt($password, $salt + "proton")` then `PMHash(bcrypt_output + modulus_bytes)`
   - Compute client ephemeral `A = g^a mod N`, client proof `M = PMHash(A || B || K)`
   - All arithmetic little-endian, 256 bytes (2048-bit)
   ```
   POST /auth/v4
   Body: {Username, ClientEphemeral: base64(A), ClientProof: base64(M), SRPSession}
   Response: {UID, AccessToken, RefreshToken, ServerProof, 2FA: {Enabled}}
   ```

4. **2FA (if enabled):**
   ```
   POST /auth/v4/2fa
   Headers: x-pm-uid: <UID>, Authorization: Bearer <AccessToken>
   Body: {"TwoFactorCode": "<TOTP code>"}
   ```
   Values: `1 = TOTP only`, `2 = FIDO2 only`, `3 = both`

### `proton-python-client` handles all of this
```python
from proton import Session
s = Session("https://mail.proton.me/api", log_dir_path="/tmp", cache_dir_path="/tmp")
s.enable_alternative_routing = False
scope = s.authenticate("user@proton.me", "password")
# If 2FA required:
s.provide_2fa("123456")
# Then use s.api_request(endpoint, method, jsondata) for everything
```

### Required headers for all requests:
```
x-pm-uid: <UID>
Authorization: Bearer <AccessToken>
x-pm-appversion: "web-calendar@5.0.0"
User-Agent: <descriptive string>
Accept: application/vnd.protonmail.v1+json
Content-Type: application/json
```

No CSRF tokens — auth is purely header-based.

## Key Unlocking Chain

**This is the biggest gap in proton-python-client** — it doesn't handle user/address key unlocking. After SRP auth you still need to:

1. `GET /core/v4/users` — get user key(s)
2. `GET /core/v4/addresses` — get address key(s)
3. `GET /core/v4/keys/salts` — get key salts
4. Derive salted key passphrase: `bcrypt(SHA-512(password), salt)` truncated
5. Decrypt user's PGP private keys with that passphrase
6. Use those to decrypt address keys, then calendar passphrases, then calendar keys

The Go library (`go-proton-api`) handles this in `unlock.go`. Need to reimplement in Python.

### Calendar key unlock:
```python
# 1. Get calendar passphrase
passphrase_resp = s.api_request(f"/calendar/v1/{cal_id}/passphrase")
member_passphrase = passphrase_resp["Passphrase"]["MemberPassphrases"][0]
# member_passphrase["Passphrase"] is armored PGP message
# member_passphrase["Signature"] is detached PGP signature
# Decrypt with address private key, verify signature

# 2. Get calendar keys
keys_resp = s.api_request(f"/calendar/v1/{cal_id}/keys")
# keys_resp["Keys"][0]["PrivateKey"] is armored PGP private key
# Unlock with decrypted passphrase from step 1
```

## Calendar API Endpoints

### Calendar management
| Method | Endpoint | Purpose |
|--------|----------|---------|
| GET | `/calendar/v1` | List all calendars |
| POST | `/calendar/v1` | Create calendar |
| GET | `/calendar/v1/{calID}` | Get calendar |
| DELETE | `/calendar/v1/{calID}` | Delete calendar |
| GET | `/calendar/v2/{calID}/bootstrap` | Full bootstrap (keys+members+settings) |
| GET | `/calendar/v1/{calID}/keys` | Get calendar keys |
| GET | `/calendar/v1/{calID}/passphrase` | Get calendar passphrase |
| GET | `/calendar/v1/{calID}/members` | Get members |

### Event operations
| Method | Endpoint | Purpose |
|--------|----------|---------|
| GET | `/calendar/v1/{calID}/events` | Query events (`Start`, `End`, `Timezone`, `Page`, `PageSize`) |
| GET | `/calendar/v1/{calID}/events/{eventID}` | Get single event |
| DELETE | `/calendar/v1/{calID}/events/{eventID}` | Delete event |
| **PUT** | **`/calendar/v1/{calID}/events/sync`** | **Create/update/delete events (batch)** |
| PUT | `/calendar/v1/{calID}/events/{eventID}/personal` | Update personal part only |

**The sync endpoint is the primary write endpoint.** No standalone `POST /events` exists. All mutations go through sync.

## Event Encryption Model

### Event data partitioning

Events are split into four parts, each serialized as iCalendar (VEVENT) fragments:

**Shared Signed (Type 2)** — plaintext, signed with address key. Server can read for indexing:
- `uid`, `dtstamp`, `dtstart`, `dtend`, `recurrence-id`, `rrule`, `exdate`, `organizer`, `sequence`

**Shared Encrypted (Type 3)** — encrypted with shared session key, signed with address key:
- `uid`, `dtstamp`, `created`, `description`, `summary`, `location`

**Calendar Signed (Type 2)** — plaintext, signed:
- `uid`, `dtstamp`, `exdate`, `status`, `transp`

**Calendar Encrypted (Type 3)** — encrypted with calendar session key:
- `uid`, `dtstamp`, `comment`

**Attendees Encrypted** — encrypted with shared session key:
- `uid`, `attendee`

### CALENDAR_CARD_TYPE enum:
```
CLEAR_TEXT = 0
ENCRYPTED = 1
SIGNED = 2
ENCRYPTED_AND_SIGNED = 3
```

### Encryption process:

1. Generate TWO AES-256 session keys (random 32 bytes each):
   - `shared_session_key` — for shared encrypted + attendees
   - `calendar_session_key` — for calendar encrypted

2. Build iCalendar fragments for each part (VCALENDAR > VEVENT wrappers)

3. Sign plaintext parts with address private key (detached PGP signature, armored)

4. Encrypt+sign encrypted parts:
   - Encrypt data with session key (AES-256)
   - Sign the **plaintext** (not ciphertext) with address private key

5. Encrypt session keys with calendar public key (ECDH X25519)

**Critical:** Signatures are always over plaintext. Signatures are armored PGP. Encrypted data is binary then base64'd.

## Event Creation Payload

`PUT /calendar/v1/{calendarID}/events/sync`

```json
{
    "MemberID": "<calendar member ID>",
    "IsImport": 0,
    "Events": [
        {
            "Overwrite": 0,
            "Event": {
                "Permissions": 3,
                "IsOrganizer": 1,
                "SharedKeyPacket": "<base64 encrypted shared session key>",
                "SharedEventContent": [
                    {
                        "Type": 2,
                        "Data": "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:random-uuid\r\nDTSTAMP:20260424T120000Z\r\nDTSTART:20260425T090000Z\r\nDTEND:20260425T100000Z\r\nSEQUENCE:0\r\nEND:VEVENT\r\nEND:VCALENDAR",
                        "Signature": "<armored PGP detached signature>"
                    },
                    {
                        "Type": 3,
                        "Data": "<base64 encrypted data>",
                        "Signature": "<armored PGP detached signature of plaintext>"
                    }
                ],
                "CalendarKeyPacket": "<base64 encrypted calendar session key>",
                "CalendarEventContent": [
                    {
                        "Type": 2,
                        "Data": "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:same-uuid\r\nDTSTAMP:20260424T120000Z\r\nSTATUS:CONFIRMED\r\nTRANSP:OPAQUE\r\nEND:VEVENT\r\nEND:VCALENDAR",
                        "Signature": "<armored PGP detached signature>"
                    },
                    {
                        "Type": 3,
                        "Data": "<base64 encrypted data>",
                        "Signature": "<armored PGP detached signature of plaintext>"
                    }
                ],
                "AttendeesEventContent": [],
                "Attendees": [],
                "Notifications": null,
                "Color": null
            }
        }
    ]
}
```

### Response:
```json
{
    "Code": 1001,
    "Responses": [
        {
            "Index": 0,
            "Response": {
                "Code": 1000,
                "Event": { /* full CalendarEvent object */ }
            }
        }
    ]
}
```

### Batch operations
The `Events` array supports multiple operations per request:
- **Create:** `Event` with full blob data + key packets
- **Update:** `ID` + `Event` (without key packets)
- **Delete:** `ID` + optional `DeletionReason`

## Reading Events (Easy Path)

For read-only access without dealing with encryption, use ICS subscription URLs:
- In Proton Calendar settings, generate a shareable link
- Produces URL like: `https://calendar.proton.me/api/calendar/v1/url/.../calendar.ics?CacheKey=...&PassphraseKey=...`
- Parse with any standard icalendar library

There's also an existing MCP server: [Rixmerz/proton-calendar-app-mcp](https://github.com/Rixmerz/proton-calendar-app-mcp) that does this.

For reading via the API (with decryption):
- `GET /calendar/v1/{calID}/events?Start=<unix>&End=<unix>&Timezone=<tz>`
- Decrypt SharedEventContent (Type 3) with shared session key
- Verify signatures on all parts

## Dependencies

```
proton-client          # SRP auth, session management
pgpy                   # PGP operations (Curve25519 support)
icalendar              # iCalendar generation/parsing
requests               # HTTP (pulled in by proton-client)
python-gnupg           # GPG operations (pulled in by proton-client)
bcrypt                 # Password hashing (pulled in by proton-client)
```

## Key References

- **Go API client (official):** https://github.com/ProtonMail/go-proton-api — best reference for endpoints and key unlocking
- **Python client (official):** https://github.com/ProtonMail/proton-python-client — SRP auth only
- **WebClients monorepo:** https://github.com/ProtonMail/WebClients — calendar crypto in `packages/shared/lib/calendar/`
- **Calendar bridge (3rd party, read-only):** https://github.com/SevenOfNine-labs/proton-calendar-bridge
- **Calendar MCP (3rd party, read-only):** https://github.com/Rixmerz/proton-calendar-app-mcp

## Implementation Plan

### Phase 1: Auth + read calendars
- Use proton-python-client for SRP auth
- List calendars, get member IDs
- Read events via ICS URL (skip decryption initially)

### Phase 2: Key unlocking
- Implement the key derivation chain: user keys -> address keys -> calendar passphrase -> calendar keys
- This is the hardest part — reference `go-proton-api/unlock.go`

### Phase 3: Event creation
- Build iCal fragments for each event part
- Implement PGP signing (detached, armored) with address key
- Implement AES-256 encryption of event data with session keys
- Implement session key encryption with calendar public key
- POST via the sync endpoint

### Phase 4: CLI interface
- `proton-cal list` — list upcoming events
- `proton-cal create "Meeting" --start "2026-04-25 09:00" --end "2026-04-25 10:00"` — create event
- `proton-cal delete <event-id>` — delete event
- Config file for credentials (or keyring integration)

## Rate Limiting
- HTTP 429 with `Retry-After` header
- Human verification challenges return code `9001`
- Retry up to 3 times with backoff
