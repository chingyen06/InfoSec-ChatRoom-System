from dataclasses import replace
from uuid import uuid4

import pytest

from client.application.identity import DeviceIdentity
from client.device import backup_keys
from client.device.backup_keys import BackupKeySet, KeyFailure, KeyPurpose, KeyState, KeyUse, RecoveryKeyError
from client.domain.context import AccountScope
from client.recovery.adapters.aesgcm_cipher import AesGcmBackupCipher


@pytest.fixture
def owner():
    return DeviceIdentity(AccountScope("https://CHAT.test:443/", uuid4()), uuid4(), "private-x-ref", "private-e-ref")


def read(keys, owner, ref, use=KeyUse.DECRYPT, purpose=KeyPurpose.BACKUP):
    return keys._key_for(owner, ref, purpose=purpose, use=use)


def test_only_explicit_provisioning_generates_keys(owner, monkeypatch):
    def unexpected(*args):
        pytest.fail("Lookup generated a replacement")

    monkeypatch.setattr(backup_keys.secrets, "token_bytes", unexpected)
    monkeypatch.setattr(backup_keys.secrets, "token_hex", unexpected)
    keys = BackupKeySet(owner)
    with pytest.raises(RecoveryKeyError, match="missing"):
        keys.active_id(owner)
    for ref in ("0" * 32, "A" * 32, " ", [], None, "x" * 4096):
        with pytest.raises(RecoveryKeyError, match="missing"):
            read(keys, owner, ref)
        with pytest.raises(RecoveryKeyError, match="missing"):
            keys.rotate(owner, ref)


def test_rotation_preserves_original_ciphertext_and_denies_old_writes(owner):
    keys = BackupKeySet(owner)
    first = keys.create(owner)
    canonical = replace(owner, scope=AccountScope("https://chat.test", owner.scope.account_id))
    assert keys.active_id(canonical) == first
    assert len(bytes.fromhex(first)) == 16
    original = read(keys, owner, first, KeyUse.ENCRYPT)
    assert type(original) is bytes and len(original) == 32
    cipher = AesGcmBackupCipher()
    nonce, ciphertext = cipher.encrypt(original, b"snapshot", aad=b"metadata")
    with pytest.raises(RecoveryKeyError, match="invalid-state"):
        keys.create(owner)
    second = keys.rotate(owner, first)
    assert first != second == keys.active_id(owner)
    assert keys.state(owner, first) is KeyState.DECRYPT_ONLY
    assert keys.state(owner, second) is KeyState.ACTIVE
    assert read(keys, owner, second, KeyUse.ENCRYPT) != original
    assert cipher.decrypt(read(keys, owner, first), nonce, ciphertext, aad=b"metadata") == b"snapshot"
    with pytest.raises(RecoveryKeyError, match="unauthorized"):
        read(keys, owner, first, KeyUse.ENCRYPT)
    with pytest.raises(RecoveryKeyError, match="invalid-state"):
        keys.rotate(owner, first)
    assert keys.active_id(owner) == second


def test_full_device_binding_applies_to_reads_and_changes(owner):
    keys = BackupKeySet(owner)
    ref = keys.create(owner)
    for other in (replace(owner, scope=replace(owner.scope, server_url="https://other.test")),
                  replace(owner, scope=replace(owner.scope, account_id=uuid4())),
                  replace(owner, device_id=uuid4()), replace(owner, x25519_key_ref="other"),
                  replace(owner, ed25519_key_ref="other"), None):
        with pytest.raises(RecoveryKeyError, match="unauthorized"):
            read(keys, other, ref)
        with pytest.raises(RecoveryKeyError, match="unauthorized"):
            keys.create(other)
        with pytest.raises(RecoveryKeyError, match="unauthorized"):
            keys.rotate(other, ref)
        with pytest.raises(RecoveryKeyError, match="unauthorized"):
            keys.retire(other, ref, KeyState.REVOKED)
        with pytest.raises(RecoveryKeyError, match="unauthorized"):
            keys.active_id(other)
    assert keys.active_id(owner) == ref
    with pytest.raises(RecoveryKeyError, match="unauthorized"):
        BackupKeySet(replace(owner, x25519_key_ref=owner.ed25519_key_ref))


@pytest.mark.parametrize("use", list(KeyUse))
def test_other_purposes_and_untyped_inputs_are_denied(owner, use):
    keys = BackupKeySet(owner)
    ref = keys.create(owner)
    others = [purpose for purpose in KeyPurpose if purpose is not KeyPurpose.BACKUP]
    for purpose in (*others, KeyPurpose.BACKUP.value, None):
        with pytest.raises(RecoveryKeyError, match="unauthorized"):
            read(keys, owner, ref, use, purpose)
    with pytest.raises(RecoveryKeyError, match="unauthorized"):
        read(keys, owner, ref, use.value)


@pytest.mark.parametrize("terminal,reason", [(KeyState.REVOKED, KeyFailure.REVOKED),
                                             (KeyState.UNAVAILABLE, KeyFailure.MISSING)])
def test_retirement_is_terminal_and_keeps_reserved_ids(owner, terminal, reason, monkeypatch):
    keys = BackupKeySet(owner)
    first = keys.create(owner)
    second = keys.rotate(owner, first)
    for ref in (first, second):
        for invalid in (KeyState.ACTIVE, KeyState.DECRYPT_ONLY, terminal.value, None):
            with pytest.raises(RecoveryKeyError, match="invalid-state"):
                keys.retire(owner, ref, invalid)
        keys.retire(owner, ref, terminal)
        assert keys.state(owner, ref) is terminal
        assert keys._keys[ref].material is None
        for use in KeyUse:
            with pytest.raises(RecoveryKeyError) as error:
                read(keys, owner, ref, use)
            assert error.value.reason is reason
        with pytest.raises(RecoveryKeyError, match="invalid-state"):
            keys.rotate(owner, ref)
        for state in KeyState:
            with pytest.raises(RecoveryKeyError, match="invalid-state"):
                keys.retire(owner, ref, state)
    with pytest.raises(RecoveryKeyError, match="missing"):
        keys.active_id(owner)
    monkeypatch.setattr(backup_keys.secrets, "token_hex", lambda _: first)
    with pytest.raises(RecoveryKeyError, match="collision"):
        keys.create(owner)
    assert keys.state(owner, first) is terminal


@pytest.mark.parametrize("collision", ["active", "decrypt-only", "material"])
def test_failed_rotation_is_atomic(owner, collision, monkeypatch):
    keys = BackupKeySet(owner)
    first = keys.create(owner)
    active = keys.rotate(owner, first)
    original = read(keys, owner, active)
    if collision == "material":
        monkeypatch.setattr(backup_keys.secrets, "token_bytes", lambda size: original if size == 32 else bytes(size))
    else:
        monkeypatch.setattr(backup_keys.secrets, "token_hex", lambda _: active if collision == "active" else first)
    with pytest.raises(RecoveryKeyError, match="collision"):
        keys.rotate(owner, active)
    assert keys.active_id(owner) == active
    assert read(keys, owner, active, KeyUse.ENCRYPT) == original
    assert keys.state(owner, first) is KeyState.DECRYPT_ONLY


def test_reject_malformed_and_substituted_records(owner):
    keys = BackupKeySet(owner)
    ref = keys.create(owner)
    entry = keys._keys[ref]
    for change in (dict(version=True), dict(version=2), dict(state="active"), dict(purpose=KeyPurpose.ARCHIVE),
                   dict(material=bytes(31)), dict(material=None), dict(state=KeyState.REVOKED), dict(key_id="bad")):
        with pytest.raises(RecoveryKeyError, match="corrupt"):
            replace(entry, **change)
    for other in (replace(entry, identity=replace(owner, device_id=uuid4())), replace(entry, key_id="0" * 32)):
        keys._keys[ref] = other
        with pytest.raises(RecoveryKeyError, match="corrupt"):
            read(keys, owner, ref)


def test_ambiguous_active_key_cannot_encrypt_or_rotate(owner):
    keys = BackupKeySet(owner)
    first = keys.create(owner)
    second = keys.rotate(owner, first)
    keys._keys[first] = replace(keys._keys[first], state=KeyState.ACTIVE)
    with pytest.raises(RecoveryKeyError, match="corrupt"):
        keys.active_id(owner)
    with pytest.raises(RecoveryKeyError, match="corrupt"):
        keys.rotate(owner, second)
    with pytest.raises(RecoveryKeyError, match="corrupt"):
        read(keys, owner, first, KeyUse.ENCRYPT)


def test_reprovisioning_does_not_reactivate_previous_keys(owner):
    keys = BackupKeySet(owner)
    first = keys.create(owner)
    original = read(keys, owner, first)
    second = keys.rotate(owner, first)
    keys.retire(owner, second, KeyState.REVOKED)
    current = keys.create(owner)
    assert current not in (first, second)
    assert keys.active_id(owner) == current
    assert keys.state(owner, first) is KeyState.DECRYPT_ONLY
    assert read(keys, owner, first) == original
    assert keys.state(owner, second) is KeyState.REVOKED


def test_no_secret_in_representations_errors_or_logs(owner, caplog, monkeypatch):
    keys = BackupKeySet(owner)
    ref = keys.create(owner)
    material = read(keys, owner, ref)
    secret = "sensitive-rejected-input"

    def fail(_):
        raise ValueError(secret)

    monkeypatch.setattr(backup_keys.secrets, "token_hex", fail)
    with pytest.raises(RecoveryKeyError, match="corrupt") as failed:
        keys.rotate(owner, ref)
    with pytest.raises(RecoveryKeyError, match="missing") as missing:
        read(keys, owner, secret)
    errors = [RecoveryKeyError(reason) for reason in (*KeyFailure, secret)]
    errors.extend([failed.value, missing.value])
    output = repr([keys, keys._keys[ref], *errors]) + "".join(map(str, errors)) + caplog.text
    for value in (secret, repr(material), material.hex(), owner.x25519_key_ref, owner.ed25519_key_ref, ref):
        assert value not in output
    assert keys.active_id(owner) == ref
