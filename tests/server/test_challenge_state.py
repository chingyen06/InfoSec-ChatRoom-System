import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.database import database
from app.device_auth import AuthError, ChallengeService
from app.models import DeviceChallenge


class FakeClock:
    def __init__(self):
        self.now = datetime(2030, 1, 1, 12, 0, 0, 123456, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def service_factory(client, clock):
    sessions = []

    def factory(ttl: int = 60) -> ChallengeService:
        session = database.session_factory()
        sessions.append(session)
        return ChallengeService(session, server_id="test-server", ttl_seconds=ttl, clock=clock)

    yield factory
    for session in sessions:
        session.close()


def ids(account, device) -> tuple[uuid.UUID, uuid.UUID]:
    return uuid.UUID(account.id), uuid.UUID(device["id"])


def test_issue_creates_32_byte_random_challenge_with_60_second_expiry(make_account, service_factory, clock):
    alice = make_account()
    user_id, device_id = ids(alice, alice.register_device())
    service = service_factory()
    connection_id = uuid.uuid4()
    first = service.issue(user_id, device_id, connection_id)
    second = service.issue(user_id, device_id, uuid.uuid4())
    assert len(first.challenge) == 32 and len(second.challenge) == 32
    assert first.challenge != second.challenge and first.id != second.id
    assert (first.expires_at - first.issued_at) == timedelta(seconds=60)
    assert first.issued_at.microsecond == 0
    assert (first.server_id, first.user_id, first.device_id, first.connection_id) == (
        "test-server", user_id, device_id, connection_id,
    )


def test_issue_records_state_in_database(make_account, service_factory):
    alice = make_account()
    user_id, device_id = ids(alice, alice.register_device())
    issued = service_factory().issue(user_id, device_id, uuid.uuid4())
    with database.session_factory() as session:
        row = session.get(DeviceChallenge, issued.id)
        assert row.used_at is None
        assert (row.issued_at, row.expires_at) == (issued.issued_at, issued.expires_at)
        assert bytes(row.challenge) == issued.challenge


def test_issue_requires_an_active_device_owned_by_the_account(make_account, service_factory, client):
    alice, bob = make_account(), make_account()
    alice_device = alice.register_device()
    service = service_factory()
    with pytest.raises(AuthError) as other:
        service.issue(uuid.UUID(bob.id), uuid.UUID(alice_device["id"]), uuid.uuid4())
    assert other.value.code == "auth_failed"
    with pytest.raises(AuthError) as missing:
        service.issue(uuid.UUID(alice.id), uuid.uuid4(), uuid.uuid4())
    assert missing.value.code == "auth_failed"
    client.delete(f"/devices/{alice_device['id']}", headers=alice.headers)
    with pytest.raises(AuthError) as revoked:
        service.issue(uuid.UUID(alice.id), uuid.UUID(alice_device["id"]), uuid.uuid4())
    assert (revoked.value.code, revoked.value.close_code) == ("device_revoked", 4403)


def test_consume_is_one_time_use(make_account, service_factory):
    alice = make_account()
    user_id, device_id = ids(alice, alice.register_device())
    service = service_factory()
    connection_id = uuid.uuid4()
    issued = service.issue(user_id, device_id, connection_id)
    assert service.consume(issued.id, user_id, device_id, connection_id).challenge == issued.challenge
    with pytest.raises(AuthError) as replay:
        service.consume(issued.id, user_id, device_id, connection_id)
    assert replay.value.code == "auth_failed"
    with database.session_factory() as session:
        assert session.get(DeviceChallenge, issued.id).used_at is not None


def test_consume_rejects_wrong_binding_without_burning_the_challenge(make_account, service_factory):
    alice, mallory = make_account(), make_account()
    user_id, device_id = ids(alice, alice.register_device())
    other_device = alice.register_device("second")
    mallory_id = uuid.UUID(mallory.id)
    service = service_factory()
    connection_id = uuid.uuid4()
    issued = service.issue(user_id, device_id, connection_id)
    for args in (
        (issued.id, mallory_id, device_id, connection_id),
        (issued.id, user_id, uuid.UUID(other_device["id"]), connection_id),
        (issued.id, user_id, device_id, uuid.uuid4()),
        (uuid.uuid4(), user_id, device_id, connection_id),
    ):
        with pytest.raises(AuthError) as error:
            service.consume(*args)
        assert error.value.code == "auth_failed"
    assert service.consume(issued.id, user_id, device_id, connection_id).id == issued.id


def test_consume_rejects_expired_challenge(make_account, service_factory, clock):
    alice = make_account()
    user_id, device_id = ids(alice, alice.register_device())
    service = service_factory()
    connection_id = uuid.uuid4()
    issued = service.issue(user_id, device_id, connection_id)
    clock.advance(59)
    assert service.consume(issued.id, user_id, device_id, connection_id).id == issued.id
    second = service.issue(user_id, device_id, connection_id)
    clock.advance(60)
    with pytest.raises(AuthError) as error:
        service.consume(second.id, user_id, device_id, connection_id)
    assert error.value.code == "challenge_expired"


def test_expired_challenges_are_purged_on_issue(make_account, service_factory, clock):
    alice = make_account()
    user_id, device_id = ids(alice, alice.register_device())
    service = service_factory()
    old = service.issue(user_id, device_id, uuid.uuid4())
    clock.advance(30)
    fresh = service.issue(user_id, device_id, uuid.uuid4())
    clock.advance(31)
    service.issue(user_id, device_id, uuid.uuid4())
    with database.session_factory() as session:
        remaining = set(session.scalars(select(DeviceChallenge.id).where(DeviceChallenge.user_id == user_id)))
    assert old.id not in remaining and fresh.id in remaining


def test_concurrent_consume_has_exactly_one_winner(make_account, service_factory):
    alice = make_account()
    user_id, device_id = ids(alice, alice.register_device())
    connection_id = uuid.uuid4()
    issued = service_factory().issue(user_id, device_id, connection_id)
    services = [service_factory() for _ in range(12)]

    def attempt(service: ChallengeService) -> bool:
        try:
            service.consume(issued.id, user_id, device_id, connection_id)
            return True
        except AuthError:
            return False

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(attempt, services))
    assert results.count(True) == 1


def test_invalidate_device_expires_only_unused_challenges_of_that_device(make_account, service_factory):
    alice = make_account()
    user_id, device_id = ids(alice, alice.register_device())
    other_id = uuid.UUID(alice.register_device("second")["id"])
    service = service_factory()
    connection_id = uuid.uuid4()
    pending = service.issue(user_id, device_id, connection_id)
    untouched = service.issue(user_id, other_id, connection_id)
    assert service.invalidate_device(device_id) == 1
    with pytest.raises(AuthError):
        service.consume(pending.id, user_id, device_id, connection_id)
    assert service.consume(untouched.id, user_id, other_id, connection_id).id == untouched.id
