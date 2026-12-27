"""Worker bridge for explicit fingerprint review. No automatic enrollment or trust."""

from dataclasses import dataclass

from client.device._recovery_wire import RecoveryTerms, digest, require
from client.device.key_transfer import TransferSource, TransferTarget


@dataclass(frozen=True, slots=True)
class TransferReview:
    source_device: str
    target_device: str
    source_x: str
    source_ed: str
    target_x: str
    target_ed: str
    backup_ref: str
    history: bool
    expires: int
    challenge_digest: str
    backup_id: str = ""
    backup_digest: str = ""
    backup_key: str = ""
    archive_keys: tuple[str, ...] = ()


class TransferDecision:
    """Keep this object on the worker. Only review and the user's decision cross the UI boundary."""

    def __init__(self, operation, data):
        self._operation = operation
        self._data = data
        if type(operation) is TransferSource:
            operation.check()
            t = operation.terms
            t.verify_proof(data, operation._endpoint.target_key)
        else:
            require(type(operation) is TransferTarget)
            t = RecoveryTerms.parse(data)
            operation._keys.endpoint.verify(t, operation.request)
        self.review = TransferReview(t.source_device, t.target_device, t.source.x25519, t.source.ed25519,
                                     t.target.x25519, t.target.ed25519, t.backup_ref, bool(t.archive_keys),
                                     t.expires, digest(t.encode()), t.backup_id, t.backup_digest,
                                     t.backup_key, t.archive_keys)

    def decide(self, review, *, confirmed=False):
        require(type(review) is TransferReview and review == self.review)
        if confirmed is not True:
            self._operation.cancel()
            return None
        if type(self._operation) is TransferSource:
            return self._operation.approve(self._data, confirmed=True)
        return self._operation.prove(self._data, confirmed=True)
