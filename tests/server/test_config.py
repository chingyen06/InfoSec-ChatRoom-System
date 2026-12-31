import pytest
from pydantic import ValidationError

from app.config import Settings

REQUIRED = {"postgres_user": "u", "postgres_password": "p", "postgres_db": "d"}


@pytest.mark.parametrize("secret", ["", "short-secret", "x" * 31, "change_me_to_a_long_random_string"])
def test_weak_jwt_secret_prevents_startup(secret):
    with pytest.raises(ValidationError) as error:
        Settings(**REQUIRED, jwt_secret=secret)
    assert "JWT_SECRET must be a random string" in str(error.value)
    assert not secret or secret not in str(error.value)


def test_missing_jwt_secret_prevents_startup(monkeypatch):
    monkeypatch.delenv("JWT_SECRET", raising=False)
    with pytest.raises(ValidationError):
        Settings(**REQUIRED)


def test_random_jwt_secret_is_accepted():
    assert Settings(**REQUIRED, jwt_secret="0123456789abcdef" * 2).jwt_secret
