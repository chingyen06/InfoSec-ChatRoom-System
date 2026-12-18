import asyncio
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from uuid import uuid4

from client.device.identity import DeviceError
from client.device.memory import MemoryDeviceProvider, MemoryDeviceStore
from client.domain.context import AccountScope


class ProviderTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.store = MemoryDeviceStore()
        self.provider = MemoryDeviceProvider(self.store)
        self.scope = AccountScope("https://chat.test", uuid4())
        self.device = str(uuid4())

    async def test_read_before_provision_and_scope_isolation(self):
        for scope in (self.scope, replace(self.scope, account_id=uuid4()),
                      replace(self.scope, server_url="https://other.test")):
            self.assertIsNone(await self.provider.load_identity(scope))
            self.assertIsNone(await self.provider.load_material(scope))
            material = self.store.provision(scope, "test")
            self.assertIsNone(await self.provider.load_identity(scope))
            self.assertEqual(await self.provider.load_material(scope), material)
            await self.provider.bind_device(material, str(uuid4()))
        with self.assertRaises(DeviceError):
            await self.provider.bind_device(replace(material, scope=self.scope), self.device)
        self.assertEqual(len(self.store._records), 3)

    async def test_binding_is_atomic_and_idempotent_across_provider_instances(self):
        material = self.store.provision(self.scope, "test")
        for invalid in (replace(material, name="other"), replace(material, ed25519_key_ref="other"),
                        replace(material, x25519_public_key=material.ed25519_public_key)):
            with self.assertRaises(DeviceError):
                await self.provider.bind_device(invalid, self.device)
        with self.assertRaises(DeviceError):
            await self.provider.bind_device(material, "bad")
        self.assertIsNone(await self.provider.load_identity(self.scope))

        def bind(device):
            try:
                return asyncio.run(MemoryDeviceProvider(self.store).bind_device(material, device))
            except DeviceError:
                return None

        with ThreadPoolExecutor(max_workers=4) as pool:
            winners = list(filter(None, pool.map(bind, [str(uuid4()) for _ in range(8)])))
        self.assertEqual(len(winners), 1)
        identity = winners[0]
        restarted = MemoryDeviceProvider(self.store)
        self.assertEqual(await restarted.load_identity(self.scope), identity)
        self.assertEqual(await restarted.bind_device(material, identity.device_id.upper()), identity)
        with self.assertRaises(DeviceError):
            self.store.provision(self.scope, "again")
        with self.assertRaises(DeviceError):
            self.store.revoke(replace(identity, device_id=self.device))
        self.store.revoke(identity)
        self.store.revoke(identity)
        await self.assert_unavailable(material, identity.device_id)

    async def assert_unavailable(self, material, device):
        with self.assertRaises(DeviceError):
            await self.provider.load_identity(self.scope)
        with self.assertRaises(DeviceError):
            await self.provider.load_material(self.scope)
        with self.assertRaises(DeviceError):
            await self.provider.bind_device(material, device)
        with self.assertRaises(DeviceError):
            self.store.provision(self.scope, "again")

    async def test_missing_or_corrupt_keys_never_reprovision(self):
        material = self.store.provision(self.scope, "test")
        record = self.store._records[self.scope]
        other = replace(self.scope, account_id=uuid4())
        self.store.provision(other, "other")
        for damaged in (None, replace(record, x_key=None), replace(record, e_key=None),
                        replace(record, x_key=self.store._records[other].x_key),
                        replace(record, references=record.references[::-1]), self.store._records[other]):
            self.store._records[self.scope] = damaged
            await self.assert_unavailable(material, self.device)

    async def test_lost_binding_is_not_treated_as_unbound(self):
        material = self.store.provision(self.scope, "test")
        await self.provider.bind_device(material, self.device)
        record = self.store._records[self.scope]
        self.store._records[self.scope] = replace(record, identity=None)
        await self.assert_unavailable(material, self.device)

    async def test_distinct_local_stores_do_not_accept_each_others_material(self):
        material = self.store.provision(self.scope, "test")
        other = MemoryDeviceStore()
        second = other.provision(self.scope, "test")
        self.assertNotEqual(material.x25519_key_ref, second.x25519_key_ref)
        self.assertNotEqual(material.ed25519_key_ref, second.ed25519_key_ref)
        self.assertNotEqual(material.x25519_public_key, second.x25519_public_key)
        self.assertNotEqual(material.ed25519_public_key, second.ed25519_public_key)
        with self.assertRaises(DeviceError):
            await self.provider.bind_device(second, self.device)
        first = await self.provider.bind_device(material, self.device)
        another = await MemoryDeviceProvider(other).bind_device(second, str(uuid4()))
        self.assertNotEqual(first.device_id, another.device_id)
