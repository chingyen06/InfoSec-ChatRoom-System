import os
from uuid import uuid4

import pytest

from client.device._container import MissingKeys
from client.device._files import _directory, _read, _transaction, _write
from client.device.identity import DeviceError
from client.domain.context import AccountScope


@pytest.fixture
def scope():
    return AccountScope("https://chat.test/../../outside", uuid4())


def test_paths_and_incomplete_storage(vault_root, scope):
    assert _directory(vault_root, scope).parent == vault_root
    for root in (vault_root / "..", "relative"):
        with pytest.raises(DeviceError):
            _directory(root, scope)
    with _transaction(vault_root, scope) as path:
        assert path is None
    with _transaction(vault_root, scope, create=True) as path:
        with pytest.raises(MissingKeys):
            _read(path)
    with pytest.raises(DeviceError):
        with _transaction(vault_root, scope, create=True):
            pytest.fail("incomplete storage overwritten")


def test_failed_replace_keeps_previous_ciphertext(vault_root, scope, monkeypatch):
    def fail(*args):
        raise OSError("interrupted")

    with _transaction(vault_root, scope, create=True) as path:
        old = os.urandom(100)
        _write(path, old, create=True)
        monkeypatch.setattr(os, "replace", fail)
        with pytest.raises(OSError):
            _write(path, os.urandom(100))
        assert _read(path) == old
        assert not list(path.parent.glob(".pending-*"))
        if os.name == "posix":
            assert path.stat().st_mode & 0o077 == 0
            path.chmod(0o644)
            with pytest.raises(DeviceError):
                _read(path)


def test_directory_redirect_rejected(vault_root, scope):
    target = vault_root / "target"
    target.mkdir(mode=0o700)
    redirect = _directory(vault_root, scope)
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(target), str(redirect))
    else:
        redirect.symlink_to(target, target_is_directory=True)
    with pytest.raises(DeviceError):
        with _transaction(vault_root, scope):
            pytest.fail("redirect followed")
    assert not list(target.iterdir())


def test_linked_file_rejected(vault_root, scope):
    source = vault_root / "foreign"
    source.write_bytes(os.urandom(100))
    with _transaction(vault_root, scope, create=True) as path:
        os.link(source, path)
        with pytest.raises(DeviceError):
            _read(path)
        path.unlink()
        if os.name == "posix":
            path.symlink_to(source)
            with pytest.raises(DeviceError):
                _read(path)
