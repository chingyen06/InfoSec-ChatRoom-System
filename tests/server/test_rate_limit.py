import time

import pytest

from app.api import auth, messages
from app.rate_limit import FramePacer, RateLimiter

PASSWORD = "password123"


def attempt(client, username: str, password: str = "wrong-password"):
    return client.post("/login", json={"username": username, "password": password})


def test_repeated_login_attempts_are_blocked_per_account(client, make_account, monkeypatch):
    victim, other = make_account(), make_account()
    monkeypatch.setattr(auth, "account_limiter", RateLimiter(3))
    assert [attempt(client, victim.username).status_code for _ in range(3)] == [401] * 3
    blocked = attempt(client, victim.username, PASSWORD)
    assert blocked.status_code == 429
    assert 1 <= int(blocked.headers["retry-after"]) <= 60
    assert attempt(client, other.username, PASSWORD).status_code == 200


def test_login_is_allowed_again_after_the_window(client, make_account, monkeypatch):
    account, now = make_account(), 0.0
    monkeypatch.setattr(auth, "account_limiter", RateLimiter(1, clock=lambda: now))
    assert attempt(client, account.username).status_code == 401
    assert attempt(client, account.username, PASSWORD).status_code == 429
    now = 60.0
    assert attempt(client, account.username, PASSWORD).status_code == 200


def test_source_limit_covers_login_and_registration(client, monkeypatch):
    monkeypatch.setattr(auth, "source_limiter", RateLimiter(2))
    assert attempt(client, "nobody-1").status_code == 401
    assert attempt(client, "nobody-2").status_code == 401
    assert attempt(client, "nobody-3").status_code == 429
    assert client.post("/register", json={"username": "nobody-4", "password": PASSWORD}).status_code == 429


def test_frame_pacer_allows_a_burst_then_spaces_frames():
    now = 0.0
    pacer = FramePacer(10, 3, clock=lambda: now)
    assert [pacer.reserve("a") for _ in range(5)] == pytest.approx([0, 0, 0, 0.1, 0.2])
    assert pacer.reserve("b") == 0
    now = 10.0
    assert [pacer.reserve("a") for _ in range(4)] == pytest.approx([0, 0, 0, 0.1])


def test_frame_pacer_drops_idle_keys():
    now = 0.0
    pacer = FramePacer(10, 3, clock=lambda: now)
    for key in range(FramePacer.SWEEP_THRESHOLD):
        pacer.reserve(key)
    now = 1.0
    pacer.reserve("a")
    assert len(pacer._next) == 1


def test_excess_frames_are_delayed_but_not_dropped(make_account, monkeypatch):
    account = make_account()
    device = account.register_device()
    monkeypatch.setattr(messages, "frame_pacer", FramePacer(20, 5))
    with account.ws(device["id"]) as websocket:
        started = time.monotonic()
        for _ in range(15):
            websocket.send_text("invalid")
        assert {websocket.receive_json()["code"] for _ in range(15)} == {"invalid_message"}
        assert time.monotonic() - started >= 0.45
