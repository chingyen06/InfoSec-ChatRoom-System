import asyncio
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from client.application.auth import StaleOperationError
from client.application.formal import formal_application
from client.application.trust import TrustActionError, TrustStatus
from client.config import ClientSettings
from client.device.trust import Fingerprints
from client.device.trust_store import TrustStore
from tests.client.device_key_fixtures import SECRET
from tests.client.test_messages import ALICE
from tests.client.test_schema_v2 import SERVER
from tests.client.trust_fixtures import TrustRest, payload, peer


class TrustApplicationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="m228-trust-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.rest = TrustRest()
        self.config = ClientSettings.from_env({}, rest_url=SERVER, data_dir=str(self.root))
        self.app = formal_application(self.config, server_id="configured", client_factory=lambda _: self.rest)
        await self.app.login(SERVER, "alice", "login-password")

    async def asyncTearDown(self):
        await self.app.close()

    async def ready(self, *, trust=True):
        await self.app.create_device_keys("Alice", SECRET)
        initialized = await self.app.initialize_device()
        self.context = initialized.context
        if trust:
            await self.app.initialize_trust(origin=self.context)

    async def inspect(self):
        return (await self.app.inspect_device_trust("bob", self.rest.peer.device_id, origin=self.context)).value

    async def approve(self):
        inspected = await self.inspect()
        return await self.app.approve_device_trust(inspected.ticket, self.rest.evidence, confirmed=True, origin=self.context)

    async def test_explicit_initialization_preserves_settings_and_never_overwrites(self):
        self.assertEqual((await self.app.trust_view()).value.status, TrustStatus.LOCKED)
        self.assertEqual(list(self.root.rglob("trust.v1")), [])
        await self.ready(trust=False)
        database = self.app._database
        with database.connect() as connection:
            settings = json.loads(connection.execute("SELECT settings_json FROM accounts").fetchone()[0])
            settings["unrelated"] = {"value": 7}
            connection.execute("UPDATE accounts SET settings_json=?", (json.dumps(settings),))
        view = (await self.app.trust_view(origin=self.context)).value
        self.assertEqual(view.status, TrustStatus.FIRST_USE)
        candidate_view = await self.inspect()
        self.assertEqual(candidate_view.fingerprints, self.rest.evidence)
        self.assertIsNone(candidate_view.ticket)
        self.assertEqual(len(view.local_fingerprints.x25519), 64)
        self.assertEqual(len(view.local_fingerprints.ed25519), 64)
        self.assertEqual(list(self.root.rglob("trust.v1")), [])
        self.assertEqual((await self.app.initialize_trust(origin=self.context)).value.status, TrustStatus.READY)
        trust_file, = self.root.rglob("trust.v1")
        previous = trust_file.read_bytes()
        with self.assertRaises(TrustActionError):
            await self.app.initialize_trust(origin=self.context)
        self.assertEqual(trust_file.read_bytes(), previous)
        self.assertIn("local-trust-" + self.context.device_id, str(trust_file))
        with database.connect() as connection:
            settings = json.loads(connection.execute("SELECT settings_json FROM accounts").fetchone()[0])
        self.assertEqual(settings["unrelated"], {"value": 7})
        self.assertTrue(settings["member2.device-key-creation.v1"])
        self.assertTrue(settings["member2.trust-creation.v1"][self.context.device_id])

    async def test_independent_double_evidence_required_and_device_decisions_are_separate(self):
        await self.ready()
        inspected = await self.inspect()
        self.assertEqual(inspected.row.state, "unverified")
        self.assertEqual(inspected.fingerprints, self.rest.evidence)
        with self.assertRaises(TrustActionError):
            await self.app.approve_device_trust(inspected.ticket, self.rest.evidence, origin=self.context)
        with self.assertRaises(TrustActionError):
            await self.app.approve_device_trust(inspected.ticket,
                Fingerprints(self.rest.evidence.ed25519, self.rest.evidence.x25519), confirmed=True, origin=self.context)
        approved = await self.approve()
        self.assertEqual(approved.value.row.state, "trusted")
        own_other, _ = peer(user_id=ALICE, device_id=str(uuid4()))
        self.rest.devices.append(dict(payload(own_other), status="active"))
        devices = (await self.app.find_peer("bob")).value.devices
        listed = (await self.app.device_trust_states((*devices, own_other), origin=self.context)).value
        self.assertEqual([row.state for row in listed.rows], ["trusted", "unverified", "unverified"])
        self.assertIsNone((await self.inspect()).ticket)

    async def test_candidate_change_during_approval_rejects_old_evidence(self):
        await self.ready()
        inspected = await self.inspect()
        replacement, _ = peer(device_id=self.rest.peer.device_id)
        self.rest.peer = replacement
        with self.assertRaises(TrustActionError) as caught:
            await self.app.approve_device_trust(inspected.ticket, self.rest.evidence, confirmed=True, origin=self.context)
        self.assertEqual(caught.exception.kind, "stale")
        self.assertEqual((await self.inspect()).row.state, "unverified")

    async def test_pin_change_stops_runtime_and_requires_new_independent_approval(self):
        await self.ready()
        await self.approve()
        replacement, evidence = peer(device_id=self.rest.peer.device_id)
        old_candidate, old_evidence = self.rest.peer, self.rest.evidence
        self.rest.peer = replacement
        inspected = await self.inspect()
        self.assertEqual(inspected.row.state, "key_changed")
        self.assertTrue(inspected.stopped)
        self.assertIsNone(self.app._device_integrations._bundle)
        with self.assertRaises(TrustActionError):
            await self.app.approve_device_trust(inspected.ticket, old_evidence, confirmed=True, origin=self.context)
        self.rest.peer = old_candidate
        self.assertEqual((await self.inspect()).row.state, "key_changed")
        self.rest.peer, self.rest.evidence = replacement, evidence
        self.assertEqual((await self.approve()).value.row.state, "trusted")

    async def test_approval_without_a_username_asks_again_without_stopping_messaging(self):
        await self.ready()
        await self.app._device_integrations.trust_operation(
            self.context, lambda store, _: store.approve(self.rest.peer, self.rest.evidence))
        bundle = self.app._device_integrations._bundle
        devices = (await self.app.find_peer("bob")).value.devices
        listed = (await self.app.device_trust_states(devices, origin=self.context)).value
        self.assertEqual((listed.rows[0].state, listed.stopped), ("needs_name", False))
        self.assertIs(self.app._device_integrations._bundle, bundle)
        inspected = await self.inspect()
        self.assertEqual((inspected.row.state, inspected.stopped), ("needs_name", False))
        self.assertIsNotNone(inspected.ticket)
        self.assertEqual((await self.approve()).value.row.state, "trusted")

    async def test_revision_race_consumes_stale_ticket(self):
        await self.ready()
        expired = await self.inspect()
        self.app._trust._tickets[expired.ticket] = replace(self.app._trust._tickets[expired.ticket], deadline=0)
        with self.assertRaises(TrustActionError) as caught:
            await self.app.approve_device_trust(expired.ticket, self.rest.evidence, confirmed=True, origin=self.context)
        self.assertEqual(caught.exception.kind, "stale")
        first, second = await self.inspect(), await self.inspect()
        await self.app.approve_device_trust(first.ticket, self.rest.evidence, confirmed=True, origin=self.context)
        with self.assertRaises(TrustActionError) as caught:
            await self.app.approve_device_trust(second.ticket, self.rest.evidence, confirmed=True, origin=self.context)
        self.assertEqual(caught.exception.kind, "stale")
        self.assertEqual((await self.inspect()).row.state, "trusted")

    async def test_cancelled_inspection_and_login_switch_cannot_apply_old_decisions(self):
        await self.ready()
        inspected = await self.inspect()
        await self.app.cancel_trust_inspection(inspected.ticket)
        with self.assertRaises(TrustActionError):
            await self.app.approve_device_trust(inspected.ticket, self.rest.evidence, confirmed=True, origin=self.context)
        inspected = await self.inspect()
        await self.app.login(SERVER, "bob", "other-password")
        with self.assertRaises(StaleOperationError):
            await self.app.approve_device_trust(inspected.ticket, self.rest.evidence, confirmed=True, origin=self.context)
        self.assertEqual((await self.app.trust_view()).value.status, TrustStatus.LOCKED)
        self.assertEqual(self.app._trust._tickets, {})

    async def test_missing_store_after_restart_is_not_recreated(self):
        await self.ready()
        await self.approve()
        trust_file, = self.root.rglob("trust.v1")
        trust_file.unlink()
        await self.app.close()
        self.app = formal_application(self.config, server_id="configured", client_factory=lambda _: self.rest)
        await self.app.login(SERVER, "alice", "login-password")
        await self.app.unlock_device_keys(SECRET)
        initialized = await self.app.initialize_device()
        view = (await self.app.trust_view(origin=initialized.context)).value
        self.assertEqual(view.status, TrustStatus.UNAVAILABLE)
        with self.assertRaises(TrustActionError):
            await self.app.initialize_trust(origin=initialized.context)
        self.assertFalse(trust_file.exists())

    async def test_corrupt_store_is_never_reset(self):
        await self.ready()
        trust_file, = self.root.rglob("trust.v1")
        trust_file.write_bytes(b"broken")
        self.assertEqual((await self.app.trust_view(origin=self.context)).value.status, TrustStatus.UNAVAILABLE)
        with self.assertRaises(TrustActionError):
            await self.app.initialize_trust(origin=self.context)
        self.assertEqual(trust_file.read_bytes(), b"broken")

    async def test_inflight_approval_stays_owned_during_logout(self):
        await self.ready()
        inspected = await self.inspect()
        entered, release = asyncio.Event(), asyncio.Event()
        original = TrustStore.approve

        async def delayed(store, *args, **kwargs):
            entered.set()
            await release.wait()
            return await original(store, *args, **kwargs)

        with patch.object(TrustStore, "approve", delayed):
            pending = asyncio.create_task(self.app.approve_device_trust(inspected.ticket,
                self.rest.evidence, confirmed=True, origin=self.context))
            await asyncio.wait_for(entered.wait(), 15)
            logout = asyncio.create_task(self.app.logout())
            try:
                await asyncio.sleep(.02)
                self.assertFalse(logout.done())
            finally:
                release.set()
            await asyncio.gather(pending, logout, return_exceptions=True)
        self.assertIsNone(self.app._auth.current_session)
        self.assertFalse(self.app._device_integrations._pending)
        self.assertFalse(self.app._device_integrations.key_access.is_unlocked(self.context))

    async def test_separate_local_devices_do_not_inherit_pins(self):
        await self.ready()
        await self.approve()
        other_root = self.root / "other-local-device"
        other_rest = TrustRest(local_device=str(uuid4()))
        other_rest.peer = self.rest.peer
        other = formal_application(ClientSettings.from_env({}, rest_url=SERVER, data_dir=str(other_root)),
            server_id="configured", client_factory=lambda _: other_rest)
        try:
            await other.login(SERVER, "alice", "login-password")
            await other.create_device_keys("other", SECRET)
            bound = await other.initialize_device()
            await other.initialize_trust(origin=bound.context)
            inspected = await other.inspect_device_trust("bob", self.rest.peer.device_id, origin=bound.context)
            self.assertEqual(inspected.value.row.state, "unverified")
            self.assertNotEqual(bound.context.device_id, self.context.device_id)
        finally:
            await other.close()
