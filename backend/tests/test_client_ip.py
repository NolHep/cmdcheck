"""Rate-limit key: a forwarded visitor IP is believed only with the shared proxy secret."""

from __future__ import annotations

from starlette.requests import Request

from app import main


def _req(headers: dict[str, str]) -> Request:
    raw = [(k.lower().encode(), v.encode()) for k, v in headers.items()]
    return Request({"type": "http", "headers": raw, "client": ("203.0.113.9", 1234)})


def test_forwarded_ip_trusted_with_secret(monkeypatch):
    monkeypatch.setattr(main, "_ADMIN_SECRET", "s3cret")
    r = _req({"x-shellhawk-client-ip": "198.51.100.7", "x-proxy-secret": "s3cret",
              "x-forwarded-for": "192.0.2.1"})
    assert main._real_ip(r) == "198.51.100.7"


def test_forwarded_ip_ignored_without_or_with_wrong_secret(monkeypatch):
    monkeypatch.setattr(main, "_ADMIN_SECRET", "s3cret")
    assert main._real_ip(_req({"x-shellhawk-client-ip": "198.51.100.7",
                               "x-forwarded-for": "192.0.2.1"})) == "192.0.2.1"
    assert main._real_ip(_req({"x-shellhawk-client-ip": "198.51.100.7", "x-proxy-secret": "nope",
                               "x-forwarded-for": "192.0.2.1"})) == "192.0.2.1"


def test_forwarded_ip_ignored_when_no_secret_configured(monkeypatch):
    monkeypatch.setattr(main, "_ADMIN_SECRET", "")
    r = _req({"x-shellhawk-client-ip": "198.51.100.7", "x-proxy-secret": "",
              "x-forwarded-for": "192.0.2.1"})
    assert main._real_ip(r) == "192.0.2.1"


def test_garbage_forwarded_ip_falls_back(monkeypatch):
    monkeypatch.setattr(main, "_ADMIN_SECRET", "s3cret")
    r = _req({"x-shellhawk-client-ip": "not-an-ip", "x-proxy-secret": "s3cret",
              "x-forwarded-for": "192.0.2.1, 192.0.2.2"})
    assert main._real_ip(r) == "192.0.2.2"
