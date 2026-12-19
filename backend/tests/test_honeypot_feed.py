"""Signed honeypot feed: ingest verification, replay protection and the privacy backstop."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app import honeypot_feed

KEY = Ed25519PrivateKey.generate()
PUB = base64.b64encode(KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def snapshot(**over) -> dict:
    now = datetime.now(UTC)
    snap = {
        "v": 1,
        "generated_at": now.isoformat(),
        "window_end": (now - timedelta(minutes=10)).isoformat(),
        "window_hours": 24,
        "delay_minutes": 10,
        "totals": {"events": 10, "sources": 2, "countries": 2, "login_attempts": 5,
                   "logins_ok": 1, "commands": 3, "downloads": 1},
        "hourly": [{"t": now.isoformat(), "n": 10}],
        "services": [{"name": "ssh", "n": 6}, {"name": "telnet", "n": 4}],
        "countries": [{"cc": "VN", "name": "Vietnam", "n": 6, "sources": 1}],
        "points": [{"lat": 16.2, "lon": 107.8, "n": 6}],
        "networks": [{"asn": 131366, "org": "Example Net", "n": 6}],
        "credentials": [{"u": "root", "p": "123456", "n": 4, "sources": 3}],
        "commands": [{"cmd": "uname -a", "n": 3, "sources": 3}],
        "techniques": [{"id": "T1110.001", "name": "Password Guessing", "n": 5}],
        "samples": [{"sha256": "a" * 64, "kind": "elf", "label": "mirai", "first_seen": now.isoformat()}],
        "sources": [{"src": "103.153.68.126", "cc": "VN", "n": 6, "listed": True},
                    {"src": "80.94.95.x", "cc": "RO", "n": 4, "listed": False}],
        "events": [{"t": now.isoformat(), "src": "80.94.95.x", "cc": "RO", "lat": 46.0,
                    "lon": 25.0, "svc": "ssh", "kind": "login_fail"}],
    }
    snap.update(over)
    return snap


def signed(snap: dict, key: Ed25519PrivateKey = KEY) -> tuple[bytes, dict]:
    body = json.dumps(snap).encode()
    return body, {"x-feed-signature": base64.b64encode(key.sign(body)).decode(),
                  "content-type": "application/json"}


@pytest.fixture(autouse=True)
def feed_env(monkeypatch):
    monkeypatch.setenv("HONEYPOT_FEED_PUBKEY", PUB)
    honeypot_feed.reset_state()
    with patch("app.db.set_setting", new=AsyncMock()), patch("app.db.get_setting", new=AsyncMock(return_value=None)):
        yield


async def test_live_waits_until_first_snapshot(client):
    r = await client.get("/honeypot/live")
    assert r.status_code == 200 and r.json() == {"status": "waiting"}


async def test_signed_snapshot_is_served(client):
    body, headers = signed(snapshot())
    r = await client.post("/honeypot/ingest", content=body, headers=headers)
    assert r.status_code == 204
    live = (await client.get("/honeypot/live")).json()
    assert live["status"] == "ok"
    assert live["snapshot"]["sources"][0]["src"] == "103.153.68.126"


async def test_wrong_key_is_refused(client):
    body, headers = signed(snapshot(), Ed25519PrivateKey.generate())
    r = await client.post("/honeypot/ingest", content=body, headers=headers)
    assert r.status_code == 401
    assert (await client.get("/honeypot/live")).json()["status"] == "waiting"


async def test_tampered_body_is_refused(client):
    body, headers = signed(snapshot())
    r = await client.post("/honeypot/ingest", content=body.replace(b"root", b"rooo"), headers=headers)
    assert r.status_code == 401


async def test_replay_and_old_snapshots_are_refused(client):
    body, headers = signed(snapshot())
    assert (await client.post("/honeypot/ingest", content=body, headers=headers)).status_code == 204
    assert (await client.post("/honeypot/ingest", content=body, headers=headers)).status_code == 409
    old = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    body, headers = signed(snapshot(generated_at=old))
    assert (await client.post("/honeypot/ingest", content=body, headers=headers)).status_code == 409


@pytest.mark.parametrize("bad", [
    {"commands": [{"cmd": "wget http://10.66.0.2/x", "n": 3, "sources": 3}]},
    {"commands": [{"cmd": "ping 192.168.1.10", "n": 3, "sources": 3}]},
    {"sources": [{"src": "172.30.10.x", "cc": "", "n": 1, "listed": False}]},
    {"credentials": [{"u": "admin", "p": "127.0.0.1", "n": 3, "sources": 3}]},
])
async def test_private_addresses_fail_the_privacy_check(client, bad):
    body, headers = signed(snapshot(**bad))
    r = await client.post("/honeypot/ingest", content=body, headers=headers)
    assert r.status_code == 422
    assert r.json()["detail"]["code"] == "privacy_check_failed"


async def test_unknown_fields_are_refused(client):
    snap = snapshot()
    snap["events"][0]["dst"] = "198.51.100.7"
    body, headers = signed(snap)
    assert (await client.post("/honeypot/ingest", content=body, headers=headers)).status_code == 422


async def test_disabled_without_public_key(client, monkeypatch):
    monkeypatch.delenv("HONEYPOT_FEED_PUBKEY")
    body, headers = signed(snapshot())
    assert (await client.post("/honeypot/ingest", content=body, headers=headers)).status_code == 503
    assert (await client.get("/honeypot/live")).json() == {"status": "disabled"}
