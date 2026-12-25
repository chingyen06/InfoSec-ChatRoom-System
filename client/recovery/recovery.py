"""Backup restoration and recovery request lifecycle managers."""

from __future__ import annotations

import json
import threading
import uuid
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from client.recovery.adapters.aesgcm_cipher import (
    AesGcmBackupCipher,
    UnconfiguredBackupKeyProvider,
)
from client.recovery.errors import (
    AccountScopeError,
    AuthorizationRequiredError,
    BackupFormatError,
    BackupKeyError,
    BackupLimitError,
    InvalidStateTransitionError,
    ValidationError,
)
from client.recovery.interfaces import (
    BackupCipher,
    BackupKeyProvider,
    BackupStorage,
    MessageRepository,
    RecoveryAuthorizer,
    backup_scope,
)
from client.recovery.models import (
    SCOPED_BACKUP_VERSION,
    KEY_LENGTH,
    AccountContext,
    AuthorizationDecision,
    BackupConfig,
    BackupEnvelope,
    MessageRecord,
    RecoveryMode,
    RecoveryRequest,
    RecoveryRequestStatus,
    RecoveryResult,
    RecoveryStatus,
    canonical_json_bytes,
    normalize_timestamp,
    normalize_uuid,
    utcnow,
)

_PAYLOAD_KEYS = frozenset(
    {"format_version", "backup_id", "owner_id", "created_at", "message_count", "messages"}
)

_ALLOWED_TRANSITIONS: dict[RecoveryRequestStatus, frozenset[RecoveryRequestStatus]] = {
    RecoveryRequestStatus.PENDING_AUTH: frozenset(
        {
            RecoveryRequestStatus.AUTHORIZED,
            RecoveryRequestStatus.CANCELLED,
            RecoveryRequestStatus.FAILED,
        }
    ),
    RecoveryRequestStatus.AUTHORIZED: frozenset(
        {
            RecoveryRequestStatus.RESTORING,
            RecoveryRequestStatus.CANCELLED,
            RecoveryRequestStatus.FAILED,
        }
    ),
    RecoveryRequestStatus.RESTORING: frozenset(
        {
            RecoveryRequestStatus.COMPLETED,
            RecoveryRequestStatus.FAILED,
        }
    ),
    RecoveryRequestStatus.COMPLETED: frozenset(),
    RecoveryRequestStatus.FAILED: frozenset(),
    RecoveryRequestStatus.CANCELLED: frozenset(),
}


class UnconfiguredRecoveryAuthorizer:
    """Default cross-device authorizer that denies authorization until P3 integration."""

    def authorize_cross_device_recovery(
        self,
        request: RecoveryRequest,
        *,
        proof: Mapping[str, Any] | None = None,
    ) -> AuthorizationDecision:
        return AuthorizationDecision(
            authorized=False,
            reason=(
                "Cross-device recovery authorization is not configured "
                "(requires P3 formal device authorization and key transfer)"
            ),
        )

    def restore_authorized(self, request, account, recovery_manager, *, dry_run):
        raise AuthorizationRequiredError("Cross-device recovery unavailable")

    def invalidate_request(self, request):
        pass


class RecoveryManager:
    """Validates, decrypts, verifies, and atomically restores encrypted backups."""

    def __init__(
        self,
        repository: MessageRepository,
        storage: BackupStorage,
        cipher: BackupCipher | None = None,
        key_provider: BackupKeyProvider | None = None,
        config: BackupConfig | None = None,
    ) -> None:
        self._repository = repository
        self._storage = storage
        self._cipher: BackupCipher = cipher if cipher is not None else AesGcmBackupCipher()
        self._key_provider: BackupKeyProvider = (
            key_provider if key_provider is not None else UnconfiguredBackupKeyProvider()
        )
        self._config = config if config is not None else BackupConfig()

    def restore_backup(
        self,
        account: AccountContext,
        backup_ref: str,
        *,
        dry_run: bool = False,
    ) -> RecoveryResult:
        """Verify and restore an encrypted backup for account without losing local history."""
        return self._restore(account, backup_ref, dry_run=dry_run)

    def _verified_snapshot(self, account, backup_ref, *, grant=None):
        if getattr(self._key_provider, "transfer_only", False) is not (grant is not None):
            raise AuthorizationRequiredError("A transfer key requires a bound cross-device grant")
        # 1. Read and enforce byte size limit.
        raw = self._storage.read_bytes(backup_ref, max_bytes=self._config.max_backup_bytes)
        if len(raw) > self._config.max_backup_bytes:
            raise BackupLimitError(
                f"Backup size {len(raw)} bytes exceeds max_backup_bytes ({self._config.max_backup_bytes})"
            )

        # 2. Parse & validate envelope format/version (header remains untrusted until AEAD succeeds).
        envelope = BackupEnvelope.from_bytes(raw)
        if grant is not None:
            grant.verify_snapshot(raw, envelope.header, self._key_provider)
        if envelope.header.algorithm != self._cipher.algorithm:
            raise BackupFormatError(
                f"Backup algorithm {envelope.header.algorithm!r} does not match cipher {self._cipher.algorithm!r}"
            )

        # 3. Fetch key for key_id.
        scope_id = backup_scope(self._key_provider, account, restore=True)
        if scope_id != envelope.header.scope_id:
            raise AccountScopeError("Backup scope mismatch")
        key = self._key_provider.get_backup_key(account.account_id, envelope.header.key_id)
        if not isinstance(key, bytes) or len(key) != KEY_LENGTH:
            raise BackupKeyError(f"Backup key must be exactly {KEY_LENGTH} bytes")

        # 4. AEAD decrypt & authenticate header AAD + ciphertext tag.
        plaintext = self._cipher.decrypt(
            key,
            envelope.nonce,
            envelope.ciphertext,
            aad=envelope.header.canonical_aad_bytes(),
        )

        # 5. Parse decrypted payload and validate owner + all message records before any write.
        messages = self._parse_and_validate_payload(plaintext, envelope, account.account_id)

        return raw, envelope, messages

    def _restore(self, account, backup_ref, *, dry_run, grant=None):
        _, envelope, messages = self._verified_snapshot(account, backup_ref, grant=grant)
        scope_id = envelope.header.scope_id
        repository = self._repository if grant is None else grant.bind(self._repository, messages)

        # 6. Check duplicates/conflicts and import atomically in a single transaction.
        if scope_id is not None:
            self._key_provider.check_current()
        batch_result = repository.import_messages_atomic(
            account.account_id,
            messages,
            dry_run=dry_run,
        )

        # 7. Report structured result.
        status = RecoveryStatus.DRY_RUN_SUCCEEDED if dry_run else RecoveryStatus.SUCCEEDED
        return RecoveryResult(
            status=status,
            backup_id=envelope.header.backup_id,
            owner_id=account.account_id,
            key_id=envelope.header.key_id,
            total_in_backup=len(messages),
            inserted=batch_result.inserted,
            skipped=batch_result.skipped,
            conflicts=batch_result.conflicts,
            dry_run=dry_run,
        )

    def _parse_and_validate_payload(
        self,
        plaintext: bytes,
        envelope: BackupEnvelope,
        expected_owner_id: uuid.UUID,
    ) -> list[MessageRecord]:
        try:
            payload = json.loads(plaintext.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            # ValueError covers UnicodeDecodeError, JSONDecodeError, and int-digit-limit errors.
            raise BackupFormatError(
                f"Decrypted backup payload is not valid UTF-8 JSON: {type(exc).__name__}"
            ) from exc

        if not isinstance(payload, dict):
            raise BackupFormatError("Decrypted backup payload must be a JSON object")
        keys = set(payload.keys())
        scoped = envelope.header.format_version == SCOPED_BACKUP_VERSION
        expected = _PAYLOAD_KEYS | {"scope_id"} if scoped else _PAYLOAD_KEYS
        if keys != expected:
            missing = sorted(expected - keys)
            extra = sorted(keys - expected)
            raise BackupFormatError(
                f"Decrypted payload fields mismatch (missing={missing}, extra={extra})"
            )

        if scoped and (payload["scope_id"] != envelope.header.scope_id or canonical_json_bytes(payload) != plaintext):
            raise BackupFormatError("Invalid scoped payload")
        if (
            type(payload["format_version"]) is not int
            or payload["format_version"] != envelope.header.format_version
        ):
            raise BackupFormatError("Payload format_version does not match envelope header")

        try:
            payload_backup_id = normalize_uuid(payload["backup_id"], "backup_id")
            payload_owner_id = normalize_uuid(payload["owner_id"], "owner_id")
            payload_created_at = normalize_timestamp(payload["created_at"], "created_at")
        except ValidationError as exc:
            raise BackupFormatError(f"Invalid payload metadata: {exc}") from exc

        if payload_backup_id != envelope.header.backup_id:
            raise BackupFormatError("Payload backup_id does not match envelope header")
        if payload_created_at != envelope.header.created_at:
            raise BackupFormatError("Payload created_at does not match envelope header")
        if payload_owner_id != envelope.header.owner_id:
            raise BackupFormatError("Payload owner_id does not match envelope header")
        if payload_owner_id != expected_owner_id:
            raise AccountScopeError(
                f"Backup owner {payload_owner_id} does not match active account {expected_owner_id}"
            )

        message_count = payload["message_count"]
        raw_messages = payload["messages"]
        if type(message_count) is not int or message_count < 0:
            raise BackupFormatError("Payload message_count must be a non-negative integer")
        if not isinstance(raw_messages, list):
            raise BackupFormatError("Payload messages must be a JSON list")
        if len(raw_messages) != message_count:
            raise BackupFormatError(
                f"Payload message_count ({message_count}) does not match messages length ({len(raw_messages)})"
            )
        if message_count > self._config.max_messages:
            raise BackupLimitError(
                f"Backup contains {message_count} messages, exceeding max_messages ({self._config.max_messages})"
            )

        validated: list[MessageRecord] = []
        for idx, item in enumerate(raw_messages):
            try:
                msg = MessageRecord.from_dict(item, allow_extra_as_extensions=False)
            except ValidationError as exc:
                raise ValidationError(f"Invalid message at index {idx}: {exc}") from exc
            if not msg.belongs_to(expected_owner_id):
                raise AccountScopeError(
                    f"Backup message {msg.id} at index {idx} does not belong to account {expected_owner_id}"
                )
            validated.append(msg)
        return validated


class RecoveryRequestManager:
    """Manages same-device recovery execution and cross-device recovery request states."""

    def __init__(self, authorizer: RecoveryAuthorizer | None = None) -> None:
        self._authorizer: RecoveryAuthorizer = (
            authorizer if authorizer is not None else UnconfiguredRecoveryAuthorizer()
        )
        self._requests: dict[uuid.UUID, RecoveryRequest] = {}
        self._lock = threading.RLock()

    def get_request(self, request_id: uuid.UUID) -> RecoveryRequest:
        req_id = normalize_uuid(request_id, "request_id")
        with self._lock:
            req = self._requests.get(req_id)
        if req is None:
            raise ValidationError(f"Unknown recovery request: {req_id}")
        return req

    def list_requests(self, account_id: uuid.UUID | None = None) -> list[RecoveryRequest]:
        owner_uuid = normalize_uuid(account_id, "account_id") if account_id is not None else None
        with self._lock:
            values = list(self._requests.values())
        if owner_uuid is None:
            return values
        return [req for req in values if req.account_id == owner_uuid]

    def _transition(
        self,
        request: RecoveryRequest,
        next_status: RecoveryRequestStatus,
        *,
        expected_status: RecoveryRequestStatus | None = None,
        authorization_ref: str | None = None,
        failure_reason: str | None = None,
        result: RecoveryResult | None = None,
    ) -> RecoveryRequest:
        with self._lock:
            current = self._requests.get(request.request_id)
            if current is None:
                raise ValidationError(f"Unknown recovery request: {request.request_id}")
            if expected_status is not None and current.status != expected_status:
                raise InvalidStateTransitionError(
                    f"Illegal recovery request transition: expected {expected_status.value}, "
                    f"got {current.status.value} -> {next_status.value}"
                )
            allowed = _ALLOWED_TRANSITIONS.get(current.status, frozenset())
            if next_status not in allowed:
                raise InvalidStateTransitionError(
                    f"Illegal recovery request transition: {current.status.value} -> {next_status.value}"
                )
            updated = replace(
                current,
                status=next_status,
                updated_at=utcnow(),
                authorization_ref=(
                    authorization_ref if authorization_ref is not None else current.authorization_ref
                ),
                failure_reason=failure_reason if failure_reason is not None else current.failure_reason,
                result=result if result is not None else current.result,
            )
            if (current.mode is RecoveryMode.CROSS_DEVICE
                    and next_status in (RecoveryRequestStatus.CANCELLED, RecoveryRequestStatus.FAILED)
                    and isinstance(self._authorizer, RecoveryAuthorizer)):
                self._authorizer.invalidate_request(current)
            self._requests[updated.request_id] = updated
            return updated

    def create_cross_device_request(
        self,
        account: AccountContext,
        *,
        target_device_id: str,
        backup_ref: str | None = None,
    ) -> RecoveryRequest:
        """Create a cross-device recovery request in PENDING_AUTH state."""
        if not isinstance(target_device_id, str) or not target_device_id.strip():
            raise ValidationError("target_device_id must be a non-empty string")
        now = utcnow()
        req = RecoveryRequest(
            request_id=uuid.uuid4(),
            account_id=account.account_id,
            target_device_id=target_device_id.strip(),
            mode=RecoveryMode.CROSS_DEVICE,
            status=RecoveryRequestStatus.PENDING_AUTH,
            backup_ref=backup_ref,
            created_at=now,
            updated_at=now,
        )
        with self._lock:
            self._requests[req.request_id] = req
        return req

    def authorize_request(
        self,
        request_id: uuid.UUID,
        *,
        proof: Mapping[str, Any] | None = None,
    ) -> RecoveryRequest:
        """Consult the RecoveryAuthorizer to transition PENDING_AUTH -> AUTHORIZED."""
        with self._lock:
            req = self.get_request(request_id)
            if req.mode != RecoveryMode.CROSS_DEVICE:
                raise InvalidStateTransitionError("Only cross-device requests require authorization")
            if req.status != RecoveryRequestStatus.PENDING_AUTH:
                raise InvalidStateTransitionError(
                    f"Cannot authorize request in state {req.status.value}"
                )

        decision = self._authorizer.authorize_cross_device_recovery(req, proof=proof)
        with self._lock:
            if self.get_request(request_id).status != RecoveryRequestStatus.PENDING_AUTH:
                raise InvalidStateTransitionError("Request changed during authorization")
        if (type(decision) is not AuthorizationDecision or decision.authorized is not True
                or not isinstance(self._authorizer, RecoveryAuthorizer)
                or type(decision.authorized_by_device_id) is not str
                or not decision.authorized_by_device_id.strip()
                or decision.authorized_by_device_id == req.target_device_id):
            raise AuthorizationRequiredError("Cross-device authorization denied")
        if (type(decision.authorization_ref) is not str or not decision.authorization_ref
                or decision.authorization_ref.strip() != decision.authorization_ref):
            raise AuthorizationRequiredError(
                "Authorizer granted access without a valid authorization_ref"
            )
        return self._transition(
            req,
            RecoveryRequestStatus.AUTHORIZED,
            expected_status=RecoveryRequestStatus.PENDING_AUTH,
            authorization_ref=decision.authorization_ref,
        )

    def execute_cross_device_restore(
        self,
        request_id: uuid.UUID,
        *,
        account: AccountContext,
        recovery_manager: RecoveryManager,
        backup_ref: str | None = None,
        dry_run: bool = False,
    ) -> RecoveryRequest:
        """Execute restore (or non-consuming dry-run preview) for an AUTHORIZED cross-device request."""
        with self._lock:
            req = self.get_request(request_id)
            if req.account_id != account.account_id:
                raise AccountScopeError("Recovery request account_id does not match active account")
            if req.mode != RecoveryMode.CROSS_DEVICE:
                raise InvalidStateTransitionError("Request is not a cross-device recovery request")
            if req.status == RecoveryRequestStatus.PENDING_AUTH:
                raise AuthorizationRequiredError(
                    "Cross-device recovery request is PENDING_AUTH and cannot restore before P3 authorization"
                )
            if req.status != RecoveryRequestStatus.AUTHORIZED:
                raise InvalidStateTransitionError(
                    f"Cannot start restore from state {req.status.value}"
                )
            if account.device_id is None or account.device_id != req.target_device_id:
                raise AuthorizationRequiredError(
                    f"Recovery request is bound to target device {req.target_device_id!r}, "
                    f"not {account.device_id!r}"
                )

            if type(dry_run) is not bool or backup_ref is not None:
                raise AuthorizationRequiredError("Cannot override an authorized backup")
            chosen_ref = req.backup_ref
            if not isinstance(chosen_ref, str) or not chosen_ref.strip():
                raise ValidationError("backup_ref must be provided to execute restore")

            if not dry_run:
                restoring_req = self._transition(
                    req,
                    RecoveryRequestStatus.RESTORING,
                    expected_status=RecoveryRequestStatus.AUTHORIZED,
                )

        if dry_run:
            result = self._authorizer.restore_authorized(req, account, recovery_manager, dry_run=True)
            with self._lock:
                if self.get_request(request_id) != req:
                    raise InvalidStateTransitionError("Request changed during preview")
                return replace(req, result=result)

        try:
            result = self._authorizer.restore_authorized(restoring_req, account, recovery_manager, dry_run=False)
        except Exception:
            self._transition(
                restoring_req,
                RecoveryRequestStatus.FAILED,
                expected_status=RecoveryRequestStatus.RESTORING,
                failure_reason="Cross-device restore failed",
            )
            raise
        return self._transition(
            restoring_req,
            RecoveryRequestStatus.COMPLETED,
            expected_status=RecoveryRequestStatus.RESTORING,
            result=result,
        )

    def execute_same_device_restore(
        self,
        account: AccountContext,
        recovery_manager: RecoveryManager,
        backup_ref: str,
        *,
        device_id: str | None = None,
        dry_run: bool = False,
    ) -> tuple[RecoveryRequest, RecoveryResult]:
        """Execute Mode A same-device restore when the device already holds the backup key."""
        chosen_device = device_id or account.device_id or "same-device"
        now = utcnow()
        req = RecoveryRequest(
            request_id=uuid.uuid4(),
            account_id=account.account_id,
            target_device_id=chosen_device,
            mode=RecoveryMode.SAME_DEVICE,
            status=RecoveryRequestStatus.RESTORING,
            backup_ref=backup_ref,
            created_at=now,
            updated_at=now,
        )
        with self._lock:
            self._requests[req.request_id] = req
        try:
            result = recovery_manager.restore_backup(account, backup_ref, dry_run=dry_run)
        except Exception as exc:
            self._transition(
                req,
                RecoveryRequestStatus.FAILED,
                expected_status=RecoveryRequestStatus.RESTORING,
                failure_reason=str(exc) or type(exc).__name__,
            )
            raise
        completed = self._transition(
            req,
            RecoveryRequestStatus.COMPLETED,
            expected_status=RecoveryRequestStatus.RESTORING,
            result=result,
        )
        return completed, result

    def cancel_request(self, request_id: uuid.UUID, *, reason: str | None = None) -> RecoveryRequest:
        """Cancel a pending or authorized recovery request."""
        with self._lock:
            req = self.get_request(request_id)
            return self._transition(req, RecoveryRequestStatus.CANCELLED, failure_reason=reason)

    def fail_request(self, request_id: uuid.UUID, *, reason: str) -> RecoveryRequest:
        """Mark a pending, authorized, or restoring request as FAILED."""
        if not isinstance(reason, str) or not reason.strip():
            raise ValidationError("failure reason must be a non-empty string")
        with self._lock:
            req = self.get_request(request_id)
            return self._transition(req, RecoveryRequestStatus.FAILED, failure_reason=reason.strip())
