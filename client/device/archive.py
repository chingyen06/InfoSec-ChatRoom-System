"""Local AEAD copies bound to the complete v2 envelope. No live protocol state."""

import hashlib
import os
from time import time

from client.crypto.encryption import decrypt_message, encrypt_message
from client.crypto.serialization import decode_base64, encode_base64
from client.device.archive_keys import ArchiveError, ArchiveKeyGone, ArchiveOmitted, RETENTION
from client.protocol.canonical import canonical_envelope_bytes, canonical_json_bytes, strict_json_loads
from client.protocol.constants import MAX_PLAINTEXT_BYTES
from client.protocol.envelope import SecureMessageEnvelope


_DOMAIN = b"InfoSec-ChatRoom/history/archive/v1\x00"
MAX_RECORD = 70000


class ArchiveExpired(ArchiveOmitted):
    """Only raised after verifying the record and its capture timestamp."""


def _metadata(grant, envelope, kind, identifier, digest, origin=None):
    context = grant.context
    h = envelope.header
    owner = (context.scope.account_id, context.device_id)
    if kind == "received":
        local = h.recipient_id, h.recipient_device_id
    elif kind in ("sent", "pending"):
        local = h.sender_id, h.sender_device_id
    else:
        raise ValueError
    if origin is not None and (kind == "pending" or origin == owner[1]):
        raise ValueError
    if local != (owner[0], origin if origin is not None else owner[1]) or h.version != 2:
        raise ValueError
    return {"server": context.scope.server_url, "account": owner[0], "device": owner[1],
            "purpose": "archive", "id": identifier, "session": h.session_id, "sequence": h.sequence,
            "digest": digest, "kind": kind}


def _binding(grant, message, kind, origin=None):
    envelope = SecureMessageEnvelope.from_message_out(message.to_message_out())
    digest = hashlib.sha256(message.raw_json.encode("utf-8")).hexdigest()
    binding = _metadata(grant, envelope, kind, message.id, digest, origin)
    if origin is not None:
        binding["origin"] = origin
    return binding


def _pending(grant, envelope, local_id):
    digest = hashlib.sha256(canonical_envelope_bytes(envelope)).hexdigest()
    return _metadata(grant, envelope, "pending", local_id, digest)


def _seal(grant, binding, plaintext, captured):
    if type(plaintext) is not bytes or len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise ArchiveError("Invalid archive input")
    salt = os.urandom(32)
    header = {"version": 1, "key": grant.active, "kind": binding["kind"], "captured": captured,
              "salt": encode_base64(salt)}
    if "origin" in binding:
        header.update(version=2, origin=binding["origin"])
    aad = _DOMAIN + canonical_json_bytes({"binding": binding, "header": header})
    key = grant._derive_record(grant.active, salt, aad, writing=True)
    nonce, ciphertext = encrypt_message(key, plaintext, aad)
    grant.check()
    return canonical_json_bytes(dict(header, nonce=encode_base64(nonce), ciphertext=encode_base64(ciphertext)))


def _parse(blob):
    if type(blob) is not bytes or not 0 < len(blob) <= MAX_RECORD:
        raise ValueError
    row = strict_json_loads(blob)
    fields = {"version", "key", "kind", "captured", "salt", "nonce", "ciphertext"}
    if row["version"] == 2:
        fields.add("origin")
        if type(row["origin"]) is not str or len(row["origin"]) != 36:
            raise ValueError
    if (set(row) != fields
            or type(row["version"]) is not int or row["version"] not in (1, 2)
            or type(row["captured"]) is not int or not 0 < row["captured"] <= int(time())
            or type(row["key"]) is not str or len(row["key"]) != 32
            or canonical_json_bytes(row) != blob):
        raise ValueError
    return row


def _decrypt(grant, binding, row):
    nonce, body = decode_base64(row.pop("nonce")), decode_base64(row.pop("ciphertext"))
    if len(body) > MAX_PLAINTEXT_BYTES + 16 or row["kind"] != binding["kind"]:
        raise ValueError
    aad = _DOMAIN + canonical_json_bytes({"binding": binding, "header": row})
    key = grant._derive_record(row["key"], decode_base64(row["salt"]), aad, writing=False)
    value = decrypt_message(key, nonce, body, aad)
    grant.check()
    if int(time()) >= row["captured"] + RETENTION:
        raise ArchiveExpired("Archive copy expired")
    return value


def _received(grant, message, plaintext):
    return _seal(grant, _binding(grant, message, "received"), plaintext, int(time()))


def _prepared(grant, local_id, envelope, plaintext):
    return _seal(grant, _pending(grant, envelope, local_id), plaintext, int(time()))


def _confirmed(grant, local_id, message, pending):
    envelope = SecureMessageEnvelope.from_message_out(message.to_message_out())
    row = _parse(pending)
    plaintext = _decrypt(grant, _pending(grant, envelope, local_id), row)
    return _seal(grant, _binding(grant, message, "sent"), plaintext, row["captured"])


def open_record(grant, message, blob):
    """Return content only after authenticating the local origin, binding and retention time."""
    try:
        row = _parse(blob)
        if row["kind"] not in ("received", "sent"):
            raise ValueError
        binding = _binding(grant, message, row["kind"], row.get("origin"))
        value = _decrypt(grant, binding, row)
        return row["kind"], row["captured"], value
    except (ArchiveExpired, ArchiveKeyGone):
        raise
    except Exception:
        raise ArchiveError("Invalid or expired archive record") from None
