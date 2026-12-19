"""Live honeypot feed: a public, read-only window onto attacks against a research honeypot.

How the data gets here
----------------------
The honeypot's SIEM runs on a private network and is never reachable from the
internet. Once a minute it builds an aggregated, privacy-scrubbed snapshot of
the last 24 hours (delayed by several minutes), signs it with an Ed25519 key
that never leaves the SIEM, and POSTs it to ``/honeypot/ingest``. This service
only verifies and stores the latest snapshot and serves it at ``/honeypot/live``.

* Authentication is a signature, not a shared secret: the server holds only the
  public key (``HONEYPOT_FEED_PUBKEY``, base64 of the raw 32-byte key), so
  nothing stored here can be used to forge a feed.
* Replay protection: a snapshot must be fresh (``generated_at`` within 15
  minutes) and newer than the one already stored.
* Defence in depth: the strict schema below bounds every field, and
  ``_privacy_problems`` rejects a snapshot that contains any non-public IP
  address, so a bug in the SIEM-side scrubber cannot leak an internal address.

With ``HONEYPOT_FEED_PUBKEY`` unset the ingest endpoint refuses everything and
``/honeypot/live`` reports ``disabled``.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import os
import re
import time
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

SETTING_KEY = "honeypot_feed_snapshot"
MAX_BODY = 256 * 1024
MAX_AGE = timedelta(minutes=15)
MAX_SKEW = timedelta(minutes=2)
STALE_AFTER = timedelta(minutes=20)
PERSIST_EVERY_S = 300

router = APIRouter(prefix="/honeypot", tags=["honeypot"])

# ── Schema ────────────────────────────────────────────────────────────────────

Count = Annotated[int, Field(ge=0, le=10**9)]
Lat = Annotated[float, Field(ge=-90, le=90)]
Lon = Annotated[float, Field(ge=-180, le=180)]
CC = Annotated[str, Field(pattern=r"^([A-Z]{2})?$")]
Slug = Annotated[str, Field(pattern=r"^[a-z0-9_.-]{1,24}$")]
# A public attacker address, either whole (listed on public blocklists) or
# with the last part masked ("203.0.113.x", "2001:db8:1::x").
Src = Annotated[str, Field(pattern=r"^[0-9a-fA-F.:]{3,45}x?$", max_length=46)]


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Totals(_M):
    events: Count
    sources: Count
    countries: Count
    login_attempts: Count
    logins_ok: Count
    commands: Count
    downloads: Count


class Bucket(_M):
    t: datetime
    n: Count


class Named(_M):
    name: Annotated[str, Field(min_length=1, max_length=40)]
    n: Count


class Country(_M):
    cc: CC
    name: Annotated[str, Field(max_length=60)]
    n: Count
    sources: Count


class Point(_M):
    lat: Lat
    lon: Lon
    n: Count


class Network(_M):
    asn: Annotated[int, Field(ge=0, le=2**32)]
    org: Annotated[str, Field(max_length=80)]
    n: Count


class Credential(_M):
    u: Annotated[str, Field(max_length=64)]
    p: Annotated[str, Field(max_length=64)]
    n: Count
    sources: Count


class Command(_M):
    cmd: Annotated[str, Field(min_length=1, max_length=200)]
    n: Count
    sources: Count


class Technique(_M):
    id: Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]
    name: Annotated[str, Field(max_length=80)]
    n: Count


class Sample(_M):
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    kind: Annotated[str, Field(max_length=40)]
    label: Annotated[str, Field(max_length=60)]
    first_seen: datetime


class Source(_M):
    src: Src
    cc: CC
    n: Count
    hosts: Annotated[int, Field(ge=1, le=256)] = 1
    listed: bool


class Event(_M):
    t: datetime
    src: Src
    cc: CC
    lat: Lat
    lon: Lon
    svc: Slug
    kind: Literal["connect", "login_fail", "login_ok", "command", "download", "probe", "exploit"]


class Snapshot(_M):
    v: Literal[1]
    generated_at: datetime
    window_end: datetime
    window_hours: Annotated[int, Field(ge=1, le=168)]
    delay_minutes: Annotated[int, Field(ge=0, le=180)]
    totals: Totals
    hourly: Annotated[list[Bucket], Field(max_length=200)]
    services: Annotated[list[Named], Field(max_length=24)]
    countries: Annotated[list[Country], Field(max_length=60)]
    points: Annotated[list[Point], Field(max_length=800)]
    networks: Annotated[list[Network], Field(max_length=20)]
    credentials: Annotated[list[Credential], Field(max_length=30)]
    commands: Annotated[list[Command], Field(max_length=25)]
    techniques: Annotated[list[Technique], Field(max_length=20)]
    samples: Annotated[list[Sample], Field(max_length=15)]
    sources: Annotated[list[Source], Field(max_length=20)]
    events: Annotated[list[Event], Field(max_length=500)]


# ── Privacy backstop ──────────────────────────────────────────────────────────

_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_IPV4_MASKED = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){2})\.x\b")


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def _is_public(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_global
    except ValueError:
        return True  # not an address (e.g. 999.1.1.1 inside a command) — nothing to leak


def _privacy_problems(raw: dict[str, Any]) -> list[str]:
    """Reject any snapshot that names a private, reserved or local address anywhere."""
    problems: list[str] = []
    for s in _strings(raw):
        for ip in _IPV4.findall(s):
            if not _is_public(ip):
                problems.append("non-public IPv4 address")
        for prefix in _IPV4_MASKED.findall(s):
            if not _is_public(prefix + ".1"):
                problems.append("non-public masked IPv4 address")
    for ev in raw.get("events", []) + raw.get("sources", []):
        src = str(ev.get("src", ""))
        if ":" in src and not src.endswith("x") and not _is_public(src):
            problems.append("non-public IPv6 address")
    return sorted(set(problems))


# ── State ─────────────────────────────────────────────────────────────────────

_state: dict[str, Any] = {"snapshot": None, "generated_at": None, "persisted": 0.0, "loaded": False}


def _public_key() -> Ed25519PublicKey | None:
    raw = os.getenv("HONEYPOT_FEED_PUBKEY", "").strip()
    if not raw:
        return None
    try:
        key = base64.b64decode(raw, validate=True)
        return Ed25519PublicKey.from_public_bytes(key) if len(key) == 32 else None
    except (binascii.Error, ValueError):
        return None


def _err(status: int, code: str, detail: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": code, "detail": detail})


async def _load_persisted() -> None:
    if _state["loaded"]:
        return
    _state["loaded"] = True
    try:
        from .db import get_setting

        stored = await get_setting(SETTING_KEY)
        if stored:
            snap = Snapshot.model_validate_json(stored)
            _state["snapshot"] = json.loads(stored)
            _state["generated_at"] = snap.generated_at
    except Exception as exc:  # noqa: BLE001 — the feed must work without the DB
        print(f"[honeypot] could not load the stored snapshot: {type(exc).__name__}")


async def _persist(body: str) -> None:
    if time.monotonic() - _state["persisted"] < PERSIST_EVERY_S:
        return
    _state["persisted"] = time.monotonic()
    try:
        from .db import set_setting

        await set_setting(SETTING_KEY, body)
    except Exception as exc:  # noqa: BLE001
        print(f"[honeypot] could not store the snapshot: {type(exc).__name__}")


def reset_state() -> None:
    """For tests."""
    _state.update(snapshot=None, generated_at=None, persisted=0.0, loaded=True)


# ── Routes ────────────────────────────────────────────────────────────────────


@router.post("/ingest", status_code=204, include_in_schema=False)
async def ingest(request: Request) -> None:
    key = _public_key()
    if key is None:
        raise _err(503, "feed_disabled", "The honeypot feed is not configured")
    body = await request.body()
    if len(body) > MAX_BODY:
        raise _err(413, "payload_too_large", "Snapshot too large")
    try:
        sig = base64.b64decode(request.headers.get("x-feed-signature", ""), validate=True)
        key.verify(sig, body)
    except (binascii.Error, ValueError, InvalidSignature):
        raise _err(401, "bad_signature", "Signature check failed") from None

    try:
        raw = json.loads(body)
        snap = Snapshot.model_validate(raw)
    except (ValueError, ValidationError):
        raise _err(422, "invalid_snapshot", "Snapshot does not match the schema") from None

    problems = _privacy_problems(raw)
    if problems:
        print(f"[honeypot] rejected a snapshot: {', '.join(problems)}")
        raise _err(422, "privacy_check_failed", "Snapshot failed the privacy check")

    now = datetime.now(UTC)
    gen = snap.generated_at if snap.generated_at.tzinfo else snap.generated_at.replace(tzinfo=UTC)
    if not (now - MAX_AGE <= gen <= now + MAX_SKEW):
        raise _err(409, "stale_snapshot", "Snapshot is too old or from the future")
    await _load_persisted()
    prev = _state["generated_at"]
    if prev is not None and gen <= prev:
        raise _err(409, "replayed_snapshot", "Snapshot is not newer than the current one")

    _state["snapshot"] = raw
    _state["generated_at"] = gen
    await _persist(body.decode())


@router.get("/live")
async def live() -> JSONResponse:
    headers = {"Cache-Control": "public, max-age=15, stale-while-revalidate=30"}
    if _public_key() is None:
        return JSONResponse({"status": "disabled"}, headers=headers)
    await _load_persisted()
    snap, gen = _state["snapshot"], _state["generated_at"]
    if snap is None:
        return JSONResponse({"status": "waiting"}, headers=headers)
    stale = datetime.now(UTC) - gen > STALE_AFTER
    return JSONResponse({"status": "stale" if stale else "ok", "snapshot": snap}, headers=headers)
