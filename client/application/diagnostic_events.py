"""Bounded local diagnostic metadata; never raw frames, identities or secrets."""

from dataclasses import dataclass
from enum import StrEnum

from client.application.context import ApplicationContractError, ContextStamp


class DiagnosticKind(StrEnum):
    PROTOCOL = "protocol"
    RECEIVE = "receive"
    ECHO = "echo"
    PEER_UNAVAILABLE = "peer_unavailable"
    REMOTE_ERROR = "remote_error"
    REMOTE_ACK = "remote_ack"
    RESOURCE_LIMIT = "resource_limit"


MAX_DIAGNOSTIC_COUNT = 65535


@dataclass(frozen=True, slots=True, repr=False)
class DiagnosticSummary:
    """Counts of omitted repeated hints; no message outcome or authorization."""

    context: ContextStamp
    counts: tuple[tuple[DiagnosticKind, int], ...]

    def __post_init__(self):
        if (type(self.context) is not ContextStamp or type(self.counts) is not tuple
                or not 1 <= len(self.counts) <= len(DiagnosticKind)):
            raise ApplicationContractError("Invalid diagnostic summary")
        seen = set()
        for item in self.counts:
            if (type(item) is not tuple or len(item) != 2 or type(item[0]) is not DiagnosticKind
                    or type(item[1]) is not int or not 1 <= item[1] <= MAX_DIAGNOSTIC_COUNT
                    or item[0] in seen):
                raise ApplicationContractError("Invalid diagnostic summary")
            seen.add(item[0])
