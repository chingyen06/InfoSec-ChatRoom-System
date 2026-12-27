"""Worker-only single-snapshot encapsulation. Never export the source vault roots."""

import secrets
from dataclasses import dataclass, field

from client.crypto.fingerprint import generate_fingerprint
from client.crypto.serialization import decode_base64, encode_base64
from client.crypto.signature import sign_message, verify_signature
from client.device import archive, _backup_container
from client.device._container import MissingKeys
from client.device._files import _read, _transaction
from client.device._recovery_wire import _load, digest, require
from client.device.archive_keys import ArchiveGrant
from client.device.backup_provider import snapshot_scope
from client.device.recovery_authorization import SourceApproval
from client.protocol.canonical import canonical_json_bytes
from client.recovery.archive import attach_archive, split_archive
from client.recovery.backup import BackupManager
from client.recovery.models import BackupEnvelope


_INFO = b"InfoSec-ChatRoom/transfer/v1/info\x00"
_SIGN = b"InfoSec-ChatRoom/transfer/v1/signature\x00"


def _suite():
    from cryptography.hazmat.primitives.hpke import Suite, KEM, KDF, AEAD
    return Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_128_GCM)


@dataclass(frozen=True, slots=True)
class Delivery:
    grant: bytes = field(repr=False)
    packet: bytes = field(repr=False)
    snapshot: bytes = field(repr=False)


def _metadata(terms, grant):
    require(len(terms.archive_keys) <= 1)
    return {"version": 1, "suite": "0020/0001/0001", "terms": terms.payload(), "grant": digest(grant)}


def _body(meta, ciphertext):
    return {"metadata": meta, "ciphertext": encode_base64(ciphertext)}


def _seal(endpoint, terms, grant, material):
    meta = _metadata(terms, grant)
    require(generate_fingerprint(endpoint.target_x) == terms.target.x25519)
    ciphertext = _suite().encrypt(material, endpoint.target_x, info=_INFO + canonical_json_bytes(meta))
    body = _body(meta, ciphertext)
    with _transaction(endpoint._provider._root, terms.scope) as path:
        record = endpoint._record(path)
        endpoint.check()
        signature = sign_message(record.e_key, _SIGN + canonical_json_bytes(body))
    return canonical_json_bytes(dict(body, signature=encode_base64(signature)))


def verify_packet(endpoint, terms, delivery):
    meta = _metadata(terms, delivery.grant)
    packet = _load(delivery.packet)
    ciphertext = decode_base64(packet["ciphertext"])
    signature = decode_base64(packet["signature"])
    body = _body(meta, ciphertext)
    require(len(ciphertext) == 80 + 32 * len(terms.archive_keys) and len(signature) == 64
            and canonical_json_bytes(dict(body, signature=encode_base64(signature))) == delivery.packet
            and verify_signature(endpoint.source_key, _SIGN + canonical_json_bytes(body), signature))
    return meta, ciphertext


def unpack(endpoint, terms, delivery, check, verified):
    meta, ciphertext = verify_packet(endpoint, terms, delivery)
    verified()
    with _transaction(endpoint._provider._root, terms.scope) as path:
        record = endpoint._record(path)
        try:
            blob = _read(path.with_name("backup.v1"), limit=_backup_container._LIMIT)
        except MissingKeys:
            pass
        else:
            local = _backup_container._open(blob, record.identity, endpoint._provider._secret(terms.scope))
            require(set(local._keys).isdisjoint((terms.backup_key, *terms.archive_keys)))
        check()
        require(generate_fingerprint(record.x_key.public_key()) == terms.target.x25519)
        material = _suite().decrypt(ciphertext, record.x_key, info=_INFO + canonical_json_bytes(meta))
    check()
    require(len(material) == 32 * (1 + len(terms.archive_keys)) and material[:32] != material[32:])
    return material


class History:
    _derive_record = ArchiveGrant._derive_record

    def __init__(self, context, identifier, root, check, *, capture):
        self.context, self.active, self.check, self.capture = context, identifier, check, capture
        self._keys = {identifier: (root, 0)}


def reseal(source, target, message, blob):
    kind, captured, value = archive.open_record(source, message, blob)
    origin = archive._parse(blob).get("origin", source.context.device_id)
    binding = archive._binding(target, message, kind, None if origin == target.context.device_id else origin)
    return archive._seal(target, binding, value, captured)


class _Copy:
    def __init__(self, endpoint, account, repo, messages, history):
        self.account, self.check_current = account, endpoint.check
        self.scope = snapshot_scope(endpoint.context.scope, account.device_id)
        self.identifier = secrets.token_hex(16)
        self.material = secrets.token_bytes(64 if history else 32)
        self.messages = []
        self.ids = ()
        if history:
            self.ids = (secrets.token_hex(16),)
            temporary = History(endpoint.context, self.ids[0], self.material[32:], endpoint.check, capture=True)
        for record in messages:
            original, encrypted = split_archive(record)
            if encrypted is not None:
                message = repo.decode_message(original)
                sealed = reseal(repo.archive.grant, temporary, message, encrypted)
                record = attach_archive(original, sealed.decode("ascii"))
            self.messages.append(record)

    def snapshot_messages(self, owner):
        require(owner == self.account.account_id)
        return self.messages

    def backup_scope(self, account, *, restore):
        require(account == self.account and restore is False)
        return self.scope

    def get_backup_key(self, owner, identifier):
        require(owner == self.account.account_id and identifier == self.identifier)
        return self.material[:32]

    def write_atomic(self, ref, data):
        self.raw = data
        return ref


class TransferSource(SourceApproval):
    def _prepare(self, account, ref, messages, raw, header, ids):
        copy = _Copy(self._endpoint, account, self._repo, messages, bool(ids))
        BackupManager(copy, copy, key_provider=copy).create_backup(account, ref, key_id=copy.identifier)
        self._material, self._snapshot = copy.material, copy.raw
        return copy.raw, BackupEnvelope.from_bytes(copy.raw).header, copy.ids

    def current(self, terms, ref):
        with self._lock:
            self.check()
            return terms == self.terms and ref is not None and ref == getattr(self, "_issued", None)

    def cancel(self):
        with self._lock:
            self._material = None
            super().cancel()

    def approve(self, proof, *, confirmed=False):
        with self._lock:
            grant = super().approve(proof, confirmed=confirmed)
            try:
                packet = _seal(self._endpoint, self.terms, grant, self._material)
                self.check()
                self._issued = digest(grant)
                return Delivery(grant, packet, self._snapshot)
            finally:
                self._material = None
