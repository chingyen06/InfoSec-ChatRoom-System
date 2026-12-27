"""Encrypted history extension for scoped, same-device snapshots."""

from dataclasses import replace

from client.recovery.errors import ValidationError
from client.recovery.models import MessageRecord


ARCHIVE_EXTENSION = "infosec-chatroom/archive-v1"


def attach_archive(record, encrypted):
    if encrypted is None:
        return record
    return replace(record, extensions={**record.extensions, ARCHIVE_EXTENSION: encrypted})


def split_archive(record):
    if type(record) is not MessageRecord or ARCHIVE_EXTENSION not in record.extensions:
        return record, None
    extensions = record.extensions.copy()
    encrypted = extensions.pop(ARCHIVE_EXTENSION)
    if type(encrypted) is not str or not 0 < len(encrypted) <= 70000 or not encrypted.isascii():
        raise ValidationError("Malformed archive extension")
    return replace(record, extensions=extensions), encrypted.encode("ascii")
