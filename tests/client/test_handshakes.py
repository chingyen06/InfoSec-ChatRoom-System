"""P2 coordination with real Member 3 crypto and memory-only approved fixtures."""

import asyncio
import base64
import json
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

from client.application.auth import AuthService, StaleOperationError
from client.application.context import ApplicationContractError
from client.application.directory import DirectoryService
from client.application.events import ApplicationEvent, FrameReceived
from client.application.handshake_events import HandshakeFailure, HandshakeIssue
from client.application.handshakes import HandshakeError, HandshakeService
from client.application.identity import DeviceIdentity
from client.application.messaging_events import EncryptedFramePrepared, HandshakeProgress, PlaintextReceived, RemoteNotice
from client.config import ClientSettings
from client.crypto.key_manager import generate_ed25519_keypair, serialize_public_key
from client.protocol.messaging_adapter import MessagingAdapter
from client.storage.database import LocalDatabase
from client.transport.http_client import HttpResponseError, HttpTransportError
from client.transport.websocket_backend import WebSocketFailure
from client.transport.websocket_client import WebSocketTransport
from tests.client.test_auth import FakeRestClient, default_handler
from tests.client.test_messages import ALICE, BOB
from tests.client.test_messaging_bridge import Sink
from tests.client.test_messaging_bridge_protocol import relay
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, SERVER


class MemoryWire:
    def __init__(self):
        self.context = None
        self.peer = None
        self.queue = asyncio.Queue()
        self.sent = []
        self.connects = self.closes = 0
        self.fail_type = None
        self.block_type = None
        self.blocked, self.release = asyncio.Event(), asyncio.Event()

    async def connect(self, context):
        self.context = context
        self.connects += 1

    async def send_frame(self, raw):
        frame = json.loads(raw)
        kind = frame["data"].get("payload", {}).get("type", frame["type"])
        if kind == self.block_type:
            self.blocked.set()
            await self.release.wait()
        if kind == self.fail_type:
            raise WebSocketFailure("send_unknown")
        self.sent.append(raw)
        if self.peer is not None:
            await self.peer.queue.put(FrameReceived(self.peer.context.stamp, relay(self.context.stamp, raw)))

    async def receive_frame(self):
        result = await self.queue.get()
        if isinstance(result, Exception):
            raise result
        return result

    async def close(self):
        self.closes += 1


class FixtureSecurity:
    """Independent fixture approvals only. Never used by the live application."""

    def __init__(self, signing, approved):
        self.signing, self.approved = signing, approved
        self.adapters = []
        self.approvals = []
        self.started, self.release = asyncio.Event(), asyncio.Event()
        self.delayed = self.denied = self.failed = False
        self.wrong_key = None
        self.resolver_calls = []

    async def confirm_key(self, scope, candidate):
        self.approvals.append((scope, candidate, threading.get_ident()))
        if self.delayed:
            self.started.set()
            await self.release.wait()
        if self.failed:
            raise RuntimeError("private provider detail")
        return None if self.denied else self.wrong_key or self.approved.get((scope.server_url, candidate.user_id, candidate.device_id))

    async def create_adapter(self, identity, resolve_key):
        def lookup(scope, user, device):
            self.resolver_calls.append(threading.get_ident())
            return resolve_key(scope, user, device)

        adapter = MessagingAdapter(scope=identity.scope, local_device_id=identity.device_id,
                                   signing_private_key=self.signing, resolve_key=lookup)
        self.adapters.append(adapter)
        return adapter


class HandshakeServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.loop_errors = []
        asyncio.get_running_loop().set_exception_handler(lambda loop, error: self.loop_errors.append(error))
        self.temporary = tempfile.TemporaryDirectory(prefix="m2-handshakes-")
        self.approved, self.devices, self.signing = {}, {}, {}
        self.auths, self.services, self.wires, self.security, self.sinks, self.clients = [], [], [], [], [], []
        for user, device, username in ((ALICE, DEVICE, "alice"), (BOB, PEER_DEVICE, "bob")):
            private, public = generate_ed25519_keypair()
            self.signing[user] = private
            self.approved[(SERVER, user, device)] = public
            self.devices[username] = [{"id": device, "user_id": user, "name": "fixture", "status": "active",
                                       "x25519_public_key": base64.b64encode(bytes(32)).decode(),
                                       "ed25519_public_key": base64.b64encode(serialize_public_key(public)).decode()}]
        for user, device, username in ((ALICE, DEVICE, "alice"), (BOB, PEER_DEVICE, "bob")):
            client = FakeRestClient(self.rest)
            config = ClientSettings.from_env({}, rest_url=SERVER, data_dir=self.temporary.name)
            auth = AuthService(config, client_factory=lambda settings, client=client: client)
            login = await auth.login(username, "fixture-password")
            auth.bind_device(login.context.stamp, device)
            login = auth.current_session.context
            wire, sink = MemoryWire(), Sink()
            provider = FixtureSecurity(self.signing[user], self.approved)
            service = HandshakeService(
                login, DeviceIdentity(login.scope, device, "fixture/x-ref", "fixture/e-ref"),
                directory=DirectoryService(auth, LocalDatabase(Path(self.temporary.name) / "unused.sqlite3")),
                transport=wire, security_provider=provider, is_current=auth.accepts, event_sink=sink,
            )
            self.auths.append(auth)
            self.services.append(service)
            self.wires.append(wire)
            self.sinks.append(sink)
            self.security.append(provider)
            self.clients.append(client)
            await service.connect()
            client.calls.clear()
        self.a, self.b = self.services
        self.wires[0].peer, self.wires[1].peer = self.wires[1], self.wires[0]

    async def asyncTearDown(self):
        for provider in self.security:
            provider.release.set()
        for wire in self.wires:
            wire.release.set()
        for service in self.services:
            await service.close()
        for auth in self.auths:
            auth.logout()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.temporary.cleanup()
        self.assertEqual(self.loop_errors, [])

    async def rest(self, method, path, kwargs):
        for username in ("alice", "bob"):
            if path == "/users/" + username + "/devices":
                return list(self.devices[username])
        return await default_handler(method, path, kwargs)

    async def until(self, predicate):
        async def poll():
            while not predicate():
                await asyncio.sleep(.001)
        await asyncio.wait_for(poll(), 2)

    def active(self, index):
        return [event for event in self.sinks[index].events if isinstance(event, HandshakeProgress) and event.session.state == "active"]

    def issues(self, index, reason):
        return [event for event in self.sinks[index].events if isinstance(event, HandshakeIssue) and event.reason == reason]

    async def established(self):
        await self.b.prepare_peer("alice", DEVICE)
        progress = await self.a.start_handshake("bob", PEER_DEVICE)
        await self.until(lambda: self.active(0) and self.active(1))
        return progress.session.session_id

    async def pending(self):
        # Only expiry tests use a shortened deadline. Normal real-crypto
        # fixtures retain the service defaults and the bounded until() wait.
        self.a._timeout = .15
        self.wires[0].peer = None
        return (await self.a.start_handshake("bob", PEER_DEVICE)).session.session_id

    async def test_idle_trust_renews_until_peer_disappears(self):
        for service in self.services:
            service._keys._ttl = .4
        sid = await self.established()
        await self.until(lambda: all(len(provider.approvals) >= 4 for provider in self.security))
        prepared = await self.a.prepare_message(
            session_id=sid, peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext=b"after renewal")
        await self.a.send_prepared(prepared)
        await self.until(lambda: any(isinstance(event, PlaintextReceived) for event in self.sinks[1].events))
        self.devices["bob"] = []
        await self.until(lambda: self.issues(0, HandshakeFailure.TRUST_CHANGED))
        self.assertIsNone(self.a._keys.resolve_key(self.a.context.scope, BOB, PEER_DEVICE))

    def outage(self, index, *errors, repeat=False):
        """Fail this client's next directory reads, or all with the last error on repeat. Return the raised errors."""
        client, pending, raised, answer = self.clients[index], list(errors), [], self.clients[index].handler

        async def handler(method, path, kwargs):
            if pending:
                raised.append(pending[0] if repeat and len(pending) == 1 else pending.pop(0))
                raise raised[-1]
            return await answer(method, path, kwargs)
        client.handler = handler
        return raised

    async def test_temporary_directory_failure_retries_within_the_lease(self):
        self.a._keys._ttl = 1
        sid = await self.established()
        raised = self.outage(0, HttpTransportError("timeout"), HttpTransportError("network"),
                             HttpResponseError(503, None, ()), HttpResponseError(429, None, ()))
        approvals = len(self.security[0].approvals)
        await self.until(lambda: len(self.security[0].approvals) > approvals + 1)
        self.assertEqual(len(raised), 4)
        self.assertEqual([item.session_id for item in self.a.session_snapshots()], [sid])
        prepared = await self.a.prepare_message(
            session_id=sid, peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext=b"after outage")
        await self.a.send_prepared(prepared)
        await self.until(lambda: any(isinstance(event, PlaintextReceived) for event in self.sinks[1].events))
        self.assertFalse(self.issues(0, HandshakeFailure.TRUST_CHANGED) + self.issues(0, HandshakeFailure.TRUST_UNCONFIRMED))

    async def test_outage_never_extends_the_lease_and_reports_unconfirmed(self):
        self.a._keys._ttl = .4
        await self.established()
        deadline = self.a._keys._entries[(BOB, PEER_DEVICE)][1]
        raised = self.outage(0, HttpTransportError("timeout"), repeat=True)
        await self.until(lambda: raised)
        self.assertEqual(self.a._keys._entries[(BOB, PEER_DEVICE)][1], deadline)
        self.assertTrue(self.a.session_snapshots())
        await self.until(lambda: self.issues(0, HandshakeFailure.TRUST_UNCONFIRMED))
        self.assertGreaterEqual(time.monotonic(), deadline)
        self.assertEqual(self.a.session_snapshots(), ())
        self.assertFalse(self.issues(0, HandshakeFailure.TRUST_CHANGED))
        self.assertFalse(self.a._renewals)

    async def test_definite_answers_end_the_session_without_waiting_for_the_lease(self):
        async def removed():
            self.devices["bob"] = []

        async def denied():
            self.security[0].denied = True

        async def failed():
            self.security[0].failed = True

        async def nothing():
            pass

        async def negotiate():
            with self.assertRaises(HandshakeError):
                await self.a.start_handshake("bob", PEER_DEVICE)

        # Noticed by the next retry, or first by a new handshake during the outage.
        for change, noticed in ((removed, nothing), (denied, nothing), (failed, nothing),
                                (removed, negotiate), (denied, negotiate), (failed, negotiate)):
            with self.subTest(change=change.__name__, noticed=noticed.__name__):
                devices = list(self.devices["bob"])
                self.a._keys._ttl = 2
                await self.established()
                for sink in self.sinks:
                    sink.events.clear()
                raised = self.outage(0, HttpTransportError("timeout"))
                await self.until(lambda: raised)
                deadline = self.a._keys._entries[(BOB, PEER_DEVICE)][1]
                await change()
                await noticed()
                await self.until(lambda: self.issues(0, HandshakeFailure.TRUST_CHANGED))
                self.assertLess(time.monotonic(), deadline)
                self.assertFalse(self.issues(0, HandshakeFailure.TRUST_UNCONFIRMED))
                self.devices["bob"] = devices
                self.security[0].denied = self.security[0].failed = False
                for sink in self.sinks:
                    sink.events.clear()

    async def test_answer_after_the_lease_is_refused_and_told_apart_from_a_change(self):
        for changed, reason in ((False, HandshakeFailure.TRUST_UNCONFIRMED), (True, HandshakeFailure.TRUST_CHANGED)):
            with self.subTest(changed=changed):
                devices = list(self.devices["bob"])
                self.a._keys._ttl = .6
                await self.established()
                for sink in self.sinks:
                    sink.events.clear()
                deadline = self.a._keys._entries[(BOB, PEER_DEVICE)][1]
                client, answer = self.clients[0], self.clients[0].handler

                async def slow(method, path, kwargs):
                    await asyncio.sleep(max(0, deadline - time.monotonic()) + .05)
                    return await answer(method, path, kwargs)
                client.handler = slow
                if changed:
                    self.devices["bob"] = []
                await self.until(lambda: any(self.issues(0, item) for item in (
                    HandshakeFailure.TRUST_CHANGED, HandshakeFailure.TRUST_UNCONFIRMED)))
                self.assertTrue(self.issues(0, reason))
                self.assertEqual(self.a.session_snapshots(), ())
                client.handler, self.devices["bob"] = answer, devices
                for sink in self.sinks:
                    sink.events.clear()

    async def test_cancel_inflight_renewal_cannot_restore_invalidated_peer(self):
        self.a._keys._ttl = .5
        await self.established()
        security = self.security[0]
        security.started.clear()
        security.delayed = True
        await asyncio.wait_for(security.started.wait(), 2)
        await self.a.invalidate_peer(BOB, PEER_DEVICE)
        security.release.set()
        await asyncio.sleep(0)
        self.assertIsNone(self.a._keys.resolve_key(self.a.context.scope, BOB, PEER_DEVICE))
        self.assertFalse(self.a._renewals)

    async def test_real_handshake_and_encrypted_exchange_use_only_approved_cache_keys(self):
        sid = await self.established()
        main_thread = threading.get_ident()
        for provider in self.security:
            self.assertTrue(all(call[2] == main_thread for call in provider.approvals))
            self.assertTrue(provider.resolver_calls)
            self.assertTrue(all(thread != main_thread for thread in provider.resolver_calls))
        for sender, receiver in ((0, 1), (1, 0)):
            prepared = await self.services[sender].prepare_message(
                session_id=sid, peer_user_id=self.services[receiver].context.scope.account_id,
                peer_device_id=self.services[receiver].context.device_id, plaintext=b"memory-only plaintext",
            )
            await self.services[sender].send_prepared(prepared)
            await self.until(lambda: any(isinstance(event, PlaintextReceived) for event in self.sinks[receiver].events))
        for sink in self.sinks:
            self.assertTrue(all(isinstance(event, ApplicationEvent) for event in sink.events))
            self.assertTrue(all(event.outgoing_frame is None for event in sink.events if isinstance(event, HandshakeProgress)))
            self.assertNotIn("memory-only", repr(sink.events))
        self.assertFalse(list(Path(self.temporary.name).iterdir()))

    async def test_worker_scheduling_delay_does_not_apply_the_expiry_test_deadline_to_normal_handshakes(self):
        adapter = self.security[1].adapters[0]
        receive = adapter.receive_frame

        def scheduled_later(raw):
            time.sleep(.2)
            return receive(raw)

        with patch.object(adapter, "receive_frame", scheduled_later):
            sid = await self.established()
        self.assertTrue(all(any(event.session.session_id == sid for event in self.active(index)) for index in (0, 1)))
        self.assertEqual(self.issues(0, HandshakeFailure.TIMEOUT), [])
        self.assertEqual(self.issues(1, HandshakeFailure.TIMEOUT), [])

    async def test_ack_is_only_a_notice_and_cannot_finish_a_handshake(self):
        sid = await self.pending()
        ack = {"v": 1, "type": "key_exchange_ack", "data": {"session_id": sid, "payload_type": "init"}}
        await self.wires[0].queue.put(FrameReceived(self.a.context, json.dumps(ack)))
        await self.until(lambda: any(isinstance(event, RemoteNotice) for event in self.sinks[0].events))
        self.assertEqual(self.active(0), [])
        with self.assertRaises(HandshakeError) as caught:
            await self.a.send_prepared(EncryptedFramePrepared(self.a.context, sid, BOB, PEER_DEVICE, "{}"))
        self.assertEqual(caught.exception.reason, HandshakeFailure.NOT_READY)
        await self.until(lambda: self.issues(0, HandshakeFailure.TIMEOUT))
        self.assertEqual(len(self.wires[0].sent), 1)

    async def test_offline_notice_does_not_identify_or_close_a_session_and_timeout_is_separate(self):
        sid = await self.pending()
        await self.wires[0].queue.put(FrameReceived(self.a.context, json.dumps(
            {"v": 1, "type": "error", "code": "device_offline", "detail": "untrusted private detail"})))
        await self.until(lambda: self.issues(0, HandshakeFailure.PEER_UNAVAILABLE))
        self.assertIsNone(self.issues(0, HandshakeFailure.PEER_UNAVAILABLE)[0].session_id)
        self.assertEqual(self.security[0].adapters[0].get_session_info(sid).state.value, "negotiating")
        await self.until(lambda: self.issues(0, HandshakeFailure.TIMEOUT))
        self.assertEqual(self.security[0].adapters[0].get_session_info(sid).state.value, "closed")

    async def test_failed_final_confirmation_closes_local_active_session_before_publishing_active(self):
        self.wires[1].fail_type = "confirmation"
        await self.b.prepare_peer("alice", DEVICE)
        progress = await self.a.start_handshake("bob", PEER_DEVICE)
        sid = progress.session.session_id
        await self.until(lambda: self.issues(1, HandshakeFailure.SEND_FAILED))
        self.assertEqual(self.active(1), [])
        self.assertEqual(self.security[1].adapters[0].get_session_info(sid).state.value, "closed")
        with self.assertRaises(HandshakeError):
            await self.b.prepare_message(session_id=sid, peer_user_id=ALICE, peer_device_id=DEVICE, plaintext=b"blocked")

    async def test_chat_waits_until_final_confirmation_write_completes(self):
        self.wires[1].block_type = "confirmation"
        await self.b.prepare_peer("alice", DEVICE)
        progress = await self.a.start_handshake("bob", PEER_DEVICE)
        sid = progress.session.session_id
        await asyncio.wait_for(self.wires[1].blocked.wait(), 1)
        preparing = asyncio.create_task(self.b.prepare_message(
            session_id=sid, peer_user_id=ALICE, peer_device_id=DEVICE, plaintext=b"after proof"))
        await asyncio.sleep(.01)
        self.assertFalse(preparing.done())
        self.assertEqual(self.active(1), [])
        self.wires[1].release.set()
        frame = await preparing
        await self.b.send_prepared(frame)
        kinds = [json.loads(raw)["data"].get("payload", {}).get("type", "message") for raw in self.wires[1].sent]
        self.assertEqual(kinds, ["response", "confirmation", "message"])

    async def test_denied_trust_never_installs_server_key_or_sends_init(self):
        self.security[0].denied = True
        with self.assertRaises(HandshakeError) as caught:
            await self.a.start_handshake("bob", PEER_DEVICE)
        self.assertEqual(caught.exception.reason, HandshakeFailure.UNTRUSTED)
        self.assertEqual(self.wires[0].sent, [])
        self.assertEqual([call[1] for call in self.clients[0].calls], ["/users/bob", "/users/bob/devices"])

    async def test_independently_approved_key_must_match_server_candidate(self):
        _, self.security[0].wrong_key = generate_ed25519_keypair()
        with self.assertRaises(HandshakeError) as caught:
            await self.a.start_handshake("bob", PEER_DEVICE)
        self.assertEqual(caught.exception.reason, HandshakeFailure.KEY_MISMATCH)
        self.assertEqual(self.wires[0].sent, [])

    async def test_absent_active_device_is_not_replaced_by_public_key_only_lookup(self):
        self.devices["bob"] = []
        with self.assertRaises(HandshakeError) as caught:
            await self.a.start_handshake("bob", PEER_DEVICE)
        self.assertEqual(caught.exception.reason, HandshakeFailure.PEER_UNAVAILABLE)
        self.assertEqual(self.security[0].approvals, [])
        self.assertFalse(any(path.startswith("/devices/") for _, path, _ in self.clients[0].calls))

    async def test_unsolicited_unapproved_init_does_not_get_a_response(self):
        await self.a.start_handshake("bob", PEER_DEVICE)
        await self.until(lambda: self.issues(1, HandshakeFailure.PROTOCOL_FAILED))
        self.assertEqual(self.wires[1].sent, [])
        self.assertEqual(self.security[1].approvals, [])

    async def test_rechecking_same_key_keeps_existing_session(self):
        sid = await self.established()
        await self.a.prepare_peer("bob", PEER_DEVICE)
        prepared = await self.a.prepare_message(session_id=sid, peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext=b"same key")
        self.assertEqual(prepared.session_id, sid)
        self.assertEqual(self.issues(0, HandshakeFailure.TRUST_CHANGED), [])

    async def test_new_approved_key_invalidates_old_session_before_cache_replacement(self):
        sid = await self.established()
        _, new_public = generate_ed25519_keypair()
        self.approved[(SERVER, BOB, PEER_DEVICE)] = new_public
        self.devices["bob"][0]["ed25519_public_key"] = base64.b64encode(serialize_public_key(new_public)).decode()
        await self.a.prepare_peer("bob", PEER_DEVICE)
        self.assertEqual(self.security[0].adapters[0].get_session_info(sid).state.value, "closed")
        self.assertTrue(self.issues(0, HandshakeFailure.TRUST_CHANGED))
        with self.assertRaises(HandshakeError):
            await self.a.prepare_message(session_id=sid, peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext=b"blocked")

    async def test_later_trust_denial_closes_old_session_and_clears_cached_key(self):
        sid = await self.established()
        self.security[0].denied = True
        with self.assertRaises(HandshakeError):
            await self.a.prepare_peer("bob", PEER_DEVICE)
        self.assertEqual(self.security[0].adapters[0].get_session_info(sid).state.value, "closed")
        self.assertIsNone(self.a._keys.resolve_key(self.a.context.scope, BOB, PEER_DEVICE))

    async def test_late_trust_approval_after_account_switch_is_discarded(self):
        self.security[0].delayed = True
        task = asyncio.create_task(self.a.start_handshake("bob", PEER_DEVICE))
        await asyncio.wait_for(self.security[0].started.wait(), 1)
        await self.auths[0].login("bob", "fixture-password")
        self.security[0].release.set()
        with self.assertRaises(StaleOperationError):
            await task
        self.assertEqual(self.wires[0].sent, [])
        self.assertIsNone(self.a._keys.resolve_key(self.a.context.scope, BOB, PEER_DEVICE))

    async def test_provider_failure_is_safe_and_does_not_fall_back_to_server_trust(self):
        self.security[0].failed = True
        with self.assertRaises(HandshakeError) as caught:
            await self.a.start_handshake("bob", PEER_DEVICE)
        self.assertEqual(caught.exception.reason, HandshakeFailure.PROVIDER_FAILED)
        self.assertNotIn("private provider", str(caught.exception))
        self.assertEqual(self.wires[0].sent, [])

    async def test_local_init_send_failure_is_not_retried_and_session_is_closed(self):
        self.wires[0].fail_type = "init"
        with self.assertRaises(HandshakeError) as caught:
            await self.a.start_handshake("bob", PEER_DEVICE)
        self.assertEqual(caught.exception.reason, HandshakeFailure.SEND_FAILED)
        self.assertTrue(self.issues(0, HandshakeFailure.SEND_FAILED))
        self.assertEqual(self.wires[0].sent, [])

    async def test_application_send_failure_closes_session_and_does_not_reencrypt(self):
        sid = await self.established()
        frame = await self.a.prepare_message(session_id=sid, peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext=b"original")
        self.wires[0].fail_type = "message"
        with self.assertRaises(HandshakeError):
            await self.a.send_prepared(frame)
        self.assertEqual(self.security[0].adapters[0].get_session_info(sid).state.value, "closed")
        self.assertEqual(json.loads(frame.raw_frame)["data"]["sequence"], 1)

    async def test_connection_loss_stops_receive_owner_and_pending_timers(self):
        await self.pending()
        await self.wires[0].queue.put(WebSocketFailure("network"))
        await self.until(lambda: self.wires[0].closes > 0)
        self.assertTrue(self.issues(0, HandshakeFailure.CONNECTION_LOST))
        await asyncio.sleep(.17)
        self.assertEqual(self.issues(0, HandshakeFailure.TIMEOUT), [])

    async def test_close_cancels_a_blocked_final_proof_without_leaking_reader(self):
        self.wires[1].block_type = "confirmation"
        await self.b.prepare_peer("alice", DEVICE)
        await self.a.start_handshake("bob", PEER_DEVICE)
        await asyncio.wait_for(self.wires[1].blocked.wait(), 1)
        await asyncio.wait_for(self.b.close(), 1)
        self.assertTrue(self.wires[1].closes)
        self.assertEqual(self.active(1), [])

    async def test_expired_trust_cannot_prepare_application_traffic(self):
        sid = await self.established()
        self.a._keys.clear()
        with self.assertRaises(HandshakeError) as caught:
            await self.a.prepare_message(session_id=sid, peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext=b"expired")
        self.assertEqual(caught.exception.reason, HandshakeFailure.NOT_READY)
        self.assertEqual(self.security[0].adapters[0].get_session_info(sid).state.value, "closed")

    async def test_old_connection_frame_cannot_mutate_current_handshake(self):
        await self.wires[0].queue.put(FrameReceived(replace(self.a.context, login_id=self.b.context.login_id), "{}"))
        await self.until(lambda: self.wires[0].closes > 0)
        self.assertEqual(self.active(0), [])
        self.assertEqual(self.wires[0].sent, [])

    async def test_missing_secure_provider_fails_before_network_connect(self):
        context = self.auths[0].current_session.context
        wire = MemoryWire()
        service = HandshakeService(context, DeviceIdentity(context.scope, DEVICE, "x", "e"),
                                   directory=None, transport=wire, is_current=self.auths[0].accepts, event_sink=Sink())
        try:
            with self.assertRaises(HandshakeError) as caught:
                await service.connect()
            self.assertEqual(caught.exception.reason, HandshakeFailure.NOT_CONFIGURED)
            self.assertEqual(wire.connects, 0)
        finally:
            await service.close()

    async def test_identity_must_match_device_bound_login(self):
        context = self.auths[0].current_session.context
        with self.assertRaises(ApplicationContractError):
            HandshakeService(context, DeviceIdentity(context.scope, PEER_DEVICE, "x", "e"),
                             directory=None, transport=MemoryWire(), is_current=self.auths[0].accepts, event_sink=Sink())

    async def test_send_timeout_closes_pending_session_without_retry(self):
        self.a._send_timeout = .1
        self.wires[0].block_type = "init"
        with self.assertRaises(HandshakeError) as caught:
            await self.a.start_handshake("bob", PEER_DEVICE)
        self.assertEqual(caught.exception.reason, HandshakeFailure.SEND_FAILED)
        self.assertEqual(len(self.issues(0, HandshakeFailure.SEND_FAILED)), 1)
        self.assertEqual(self.wires[0].sent, [])

    async def test_event_delivery_failure_retires_connection_instead_of_continuing_crypto(self):
        class BrokenSink:
            def publish(self, event):
                raise RuntimeError("private consumer detail")

        self.a._sink = BrokenSink()
        with self.assertRaises(HandshakeError) as caught:
            await self.a.start_handshake("bob", PEER_DEVICE)
        self.assertEqual(caught.exception.reason, HandshakeFailure.EVENTS_FAILED)
        await self.until(lambda: self.wires[0].closes > 0)
        with self.assertRaises(HandshakeError):
            await self.a.start_handshake("bob", PEER_DEVICE)

    async def test_real_websocket_transport_relays_handshake_and_encrypted_frame(self):
        from websockets.asyncio.server import serve

        sockets, contexts = {}, {}

        async def route(socket):
            device = parse_qs(urlsplit(socket.request.path).query)["device_id"][0]
            sockets[device] = socket
            async for raw in socket:
                recipient = json.loads(raw)["data"]["recipient_device_id"]
                await sockets[recipient].send(relay(contexts[device], raw))

        async with serve(route, "127.0.0.1", 0) as server:
            rest_url = "http://127.0.0.1:" + str(server.sockets[0].getsockname()[1])
            pair, sinks = [], []
            try:
                for user, device, username in ((ALICE, DEVICE, "alice"), (BOB, PEER_DEVICE, "bob")):
                    config = ClientSettings.from_env({}, rest_url=rest_url, data_dir=self.temporary.name)
                    auth = AuthService(config, client_factory=lambda settings: FakeRestClient(self.rest))
                    session = await auth.login(username, "fixture-password")
                    auth.bind_device(session.context.stamp, device)
                    login = auth.current_session.context
                    contexts[device] = login.stamp
                    approved = {(rest_url, owner, identifier): self.approved[(SERVER, owner, identifier)]
                                for owner, identifier in ((ALICE, DEVICE), (BOB, PEER_DEVICE))}
                    sink = Sink()
                    service = HandshakeService(
                        login, DeviceIdentity(login.scope, device, "fixture-x", "fixture-e"),
                        directory=DirectoryService(auth, LocalDatabase(Path(self.temporary.name) / "wire-unused.sqlite3")),
                        transport=WebSocketTransport(config, retry_delays=()),
                        security_provider=FixtureSecurity(self.signing[user], approved), is_current=auth.accepts,
                        event_sink=sink, handshake_timeout=2,
                    )
                    self.auths.append(auth)
                    self.services.append(service)
                    pair.append(service)
                    sinks.append(sink)
                    await service.connect()
                await self.until(lambda: len(sockets) == 2)
                await pair[1].prepare_peer("alice", DEVICE)
                progress = await pair[0].start_handshake("bob", PEER_DEVICE)
                await self.until(lambda: all(any(isinstance(event, HandshakeProgress) and event.session.state == "active"
                                                for event in sink.events) for sink in sinks))
                frame = await pair[0].prepare_message(session_id=progress.session.session_id, peer_user_id=BOB,
                                                      peer_device_id=PEER_DEVICE, plaintext=b"over real websocket")
                await pair[0].send_prepared(frame)
                await self.until(lambda: any(isinstance(event, PlaintextReceived) for event in sinks[1].events))
                received = next(event for event in sinks[1].events if isinstance(event, PlaintextReceived))
                self.assertEqual(received.plaintext, b"over real websocket")
            finally:
                for service in pair:
                    await service.close()


if __name__ == "__main__":
    unittest.main()
