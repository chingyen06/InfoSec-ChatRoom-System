"""Create empty conversations without changing message or device stores."""

import sqlite3
from contextlib import closing
from dataclasses import dataclass

from client.domain.context import AccountScope, AccountScopeError, normalize_uuid
from client.storage.database import LocalDatabase
from client.storage.messages import MessageStorageError


@dataclass(frozen=True, slots=True, repr=False)
class ConversationReference:
    scope: AccountScope
    peer_id: str
    peer_username: str


@dataclass(frozen=True)
class ConversationRepository:
    """The owning account must already exist, as for MessageRepository writes."""

    database: LocalDatabase
    scope: AccountScope

    def open_conversation(self, peer_id: str, peer_username: str) -> ConversationReference:
        try:
            peer_id = normalize_uuid(peer_id)
        except ValueError:
            raise AccountScopeError("Conversation peer must be a UUID") from None
        if type(peer_username) is not str or not 1 <= len(peer_username) <= 64:
            raise AccountScopeError("Peer username must contain between 1 and 64 characters")
        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    connection.execute(
                        """
                        INSERT INTO conversations (server_url, account_id, peer_id, peer_username)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT (server_url, account_id, peer_id) DO UPDATE SET
                            peer_username = excluded.peer_username,
                            updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                        """,
                        (self.scope.server_url, self.scope.account_id, peer_id, peer_username),
                    )
            except sqlite3.Error:
                raise MessageStorageError("Local conversation could not be saved") from None
        return ConversationReference(self.scope, peer_id, peer_username)
