import tempfile
import unittest
import uuid
from contextlib import closing
from dataclasses import asdict, replace
from pathlib import Path

from client.application.context import ApplicationContractError, LoginContext
from client.domain.context import AccountScope
from client.storage.database import LocalDatabase
from client.storage.outbox import OutboxRepository
from tests.client import test_outbox as fixtures
from tests.client.test_messages import ALICE, BOB
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, SERVER


class ChatStorageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="m2-chat-storage-")
        self.addCleanup(temporary.cleanup)
        self.database = LocalDatabase(Path(temporary.name) / "test.sqlite3")
        self.context = LoginContext(AccountScope(SERVER, ALICE), "fixture-token", device_id=DEVICE).stamp
        fixtures.seed(self.database, self.context)
        self.repository = OutboxRepository(self.database, self.context.scope)
        self.local_id = str(uuid.uuid4())
        self.repository.enqueue(self.local_id, fixtures.prepared(self.context))

    def test_metadata_list_is_scoped_by_server_account_and_sender(self):
        item, = self.repository.list_items(DEVICE)
        self.assertEqual(item.local_id, self.local_id)
        self.assertNotIn("frame_json", asdict(item))
        for scope, sender in ((AccountScope("https://other.example.test", ALICE), DEVICE),
                              (AccountScope(SERVER, BOB), DEVICE), (self.context.scope, PEER_DEVICE)):
            self.assertEqual(OutboxRepository(self.database, scope).list_items(sender), ())
        for limit in (0, 101, True, "1"):
            with self.assertRaises(ApplicationContractError):
                self.repository.list_items(DEVICE, limit=limit)

    def test_legacy_null_session_and_unparsed_ciphertext_remain_visible_without_rewriting(self):
        with closing(self.database.connect()) as db:
            with db:
                db.execute("UPDATE outbox SET session_id=NULL, frame_json='legacy-opaque-frame'")
        item, = self.repository.list_items(DEVICE)
        self.assertIsNone(item.session_id)
        with closing(self.database.connect()) as db:
            self.assertEqual(db.execute("SELECT frame_json FROM outbox").fetchone()[0], "legacy-opaque-frame")
