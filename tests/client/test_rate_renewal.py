import unittest
from unittest.mock import AsyncMock, patch

from client.application.handshake_events import HandshakeFailure
from client.transport.http_client import HttpResponseError
from tests.client import test_handshakes as fixtures
from tests.client.test_messages import BOB
from tests.client.test_schema_v2 import PEER_DEVICE


class RateRenewalTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = fixtures.HandshakeServiceTests.asyncSetUp
    asyncTearDown = fixtures.HandshakeServiceTests.asyncTearDown
    rest = fixtures.HandshakeServiceTests.rest
    until = fixtures.HandshakeServiceTests.until
    active = fixtures.HandshakeServiceTests.active
    issues = fixtures.HandshakeServiceTests.issues
    established = fixtures.HandshakeServiceTests.established

    async def test_retry_after_does_not_retry_early_or_extend_an_unconfirmed_trust_lease(self):
        self.a._keys._ttl = self.b._keys._ttl = .24
        sid = await self.established()
        with patch.object(self.a._directory, 'check_peer_device',
                          new=AsyncMock(side_effect=HttpResponseError(429, None, (), retry_after=1))) as directory:
            await self.until(lambda: self.issues(0, HandshakeFailure.TRUST_UNCONFIRMED))
            self.assertEqual(directory.await_count, 1)
        self.assertIsNone(self.a._keys.resolve_key(self.a.context.scope, BOB, PEER_DEVICE))
        self.assertNotIn(sid, self.a._ready)
        self.assertFalse(self.a._bridge._closed)
