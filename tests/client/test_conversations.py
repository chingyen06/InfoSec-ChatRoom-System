import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from client.domain.context import AccountScope, AccountScopeError
from client.storage import LocalDatabase, MessageRepository, MessageStorageError
from client.storage.conversations import ConversationRepository
from client.storage.queries import MessageQueries
from tests.client.test_messages import ALICE, BOB, CAROL
from tests.client.test_schema_v2 import SERVER


class ConversationRepositoryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="m2-conversation-")
        self.addCleanup(temporary.cleanup)
        self.database = LocalDatabase(Path(temporary.name) / "client.sqlite3")
        self.scope = AccountScope(SERVER, ALICE)
        self.repository = ConversationRepository(self.database, self.scope)

    def test_conversations_remain_isolated_across_accounts_and_servers(self):
        scopes = (self.scope, AccountScope(SERVER, CAROL), AccountScope("https://other.example.test/api", ALICE))
        for index, scope in enumerate(scopes):
            MessageRepository(self.database, scope).save_account("account-" + str(index))
            ConversationRepository(self.database, scope).open_conversation(BOB, "peer-" + str(index))
        for index, scope in enumerate(scopes):
            with self.subTest(scope=scope):
                summaries = MessageQueries(self.database, scope).list_conversations()
                self.assertEqual(len(summaries), 1)
                self.assertEqual(summaries[0].peer_username, "peer-" + str(index))

    def test_reopen_updates_only_peer_name_and_preserves_creation_time(self):
        MessageRepository(self.database, self.scope).save_account("alice")
        self.repository.open_conversation(BOB.upper(), "old-name")
        with closing(self.database.connect()) as connection:
            before = connection.execute("SELECT created_at FROM conversations").fetchone()[0]
        result = ConversationRepository(LocalDatabase(self.database.path), self.scope).open_conversation(BOB, "new-name")
        self.assertEqual(result.peer_id, BOB)
        with closing(self.database.connect()) as connection:
            rows = connection.execute("SELECT peer_id, peer_username, created_at FROM conversations").fetchall()
            self.assertEqual([tuple(row) for row in rows], [(BOB, "new-name", before)])

    def test_missing_local_account_rolls_back_without_leaking_input_or_path(self):
        with self.assertRaises(MessageStorageError) as caught:
            self.repository.open_conversation(BOB, "private-peer")
        self.assertNotIn("private", str(caught.exception))
        self.assertNotIn(str(self.database.path), str(caught.exception))
        with closing(self.database.connect()) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM conversations").fetchone()[0], 0)

    def test_invalid_local_metadata_does_not_create_a_database(self):
        for peer_id, username in (("private-invalid-id", "bob"), (BOB, ""), (BOB, None), (BOB, "x" * 65)):
            with self.subTest(peer_id=peer_id), self.assertRaises(AccountScopeError):
                self.repository.open_conversation(peer_id, username)
        self.assertFalse(self.database.path.exists())


if __name__ == "__main__":
    unittest.main()
