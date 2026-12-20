"""Defer P3 DeviceIntegration until the login and unlock grant are known."""

import asyncio
from dataclasses import dataclass, field, replace

from client.application.auth import StaleOperationError
from client.application.context import ApplicationContractError
from client.config import ConfigurationError
from client.device.identity import DeviceError
from client.device.integration import DeviceIntegration
from client.device.trust_resolver import TrustResolver
from client.device.trust_store import TrustStore
from client.device.trust import TrustState
from client.domain.context import AccountScope

_CONFIG_ACCOUNT = "00000000-0000-4000-8000-000000000000"
# P3 owns its 65s authentication deadline and 5s failure close. Keep the raw
# network open limit at 10s while allowing that full contract plus setup overhead.
DEVICE_SETUP_TIMEOUT = 85


class DeviceCleanupError(ApplicationContractError):
    pass


class DeviceEndpointError(ApplicationContractError):
    pass


def endpoint_key(url):
    return AccountScope(url, _CONFIG_ACCOUNT).server_url


def validate_server_id(value):
    if (type(value) is not str or not 1 <= len(value) <= 64 or not value.strip()
            or not value.isprintable()):
        raise ConfigurationError("Device authentication configuration is invalid")
    return value


@dataclass(eq=False, repr=False)
class _Bundle:
    context: object
    token: object
    epoch: int
    integration: DeviceIntegration
    trust: TrustResolver
    store: TrustStore
    jobs: set = field(default_factory=set)
    adapters: list = field(default_factory=list)


class DeviceRuntime:
    """Three application ports dispatch exclusively to the current P3 bundle.

    No trust records are initialized or approved here. A missing store remains
    missing until an explicit trust-management action authorizes creation.
    """

    def __init__(self, key_access, endpoints):
        self.key_access = key_access
        self._endpoints = {endpoint_key(url): validate_server_id(identifier) for url, identifier in endpoints.items()}
        self.identity_provider = self
        self.security_provider = self
        self._context, self._bundle = None, None
        self._epoch = 0
        self._pending, self._failed = set(), set()
        self._prepare_lock = asyncio.Lock()
        self._closed = False
        self.policy = None
        self.trust_changed = None

    def validate_endpoint(self, settings):
        if endpoint_key(settings.rest_url) not in self._endpoints:
            raise DeviceEndpointError("Device authentication endpoint is not configured")

    @property
    def cleanup_failed(self):
        return bool(self._failed)

    def accepts(self, context):
        bundle = self._bundle
        return (bundle is not None and bundle.context == context and
                self._current(bundle.context, bundle.token, bundle.epoch))

    def runtime_guard(self, context):
        bundle = self._require(context.scope)
        return lambda: self._bundle is bundle and self.accepts(context)

    def context_changed(self, context):
        previous = self._context
        if (context is None or previous is None or
                context != previous):
            self.retire()
        self._context = context

    def _current(self, context, token, epoch):
        active = self._context
        return (not self._closed and active is not None and epoch == self._epoch
                and active == context
                and token is not None and self.key_access.token_for(active) is token)

    def _finished(self, task):
        self._pending.discard(task)
        if not task.cancelled():
            task.exception()

    def _spawn(self, operation):
        task = asyncio.create_task(operation)
        self._pending.add(task)
        task.add_done_callback(self._finished)
        return task

    def retire(self, *, keep_context=False):
        self._epoch += 1
        bundle, self._bundle = self._bundle, None
        if not keep_context:
            self._context = None
        if bundle is not None:
            self._spawn(self._dispose(bundle))

    async def _dispose(self, bundle):
        while bundle.jobs:
            await asyncio.wait(tuple(bundle.jobs))

        def close():
            failed = False
            try:
                bundle.trust.invalidate()
            except Exception:
                failed = True
            for adapter in bundle.adapters:
                try:
                    adapter.close()
                except Exception:
                    failed = True
            if failed:
                raise DeviceCleanupError("Old device resources are unavailable")

        try:
            await asyncio.to_thread(close)
        except Exception:
            self._failed.add(bundle)
        else:
            self._failed.discard(bundle)

    async def drain(self, *, retry_failed=False):
        if retry_failed:
            for bundle in tuple(self._failed):
                self._failed.discard(bundle)
                self._spawn(self._dispose(bundle))
        while self._pending:
            await asyncio.wait(tuple(self._pending))
        if self._failed:
            raise DeviceCleanupError("Old device resources have not closed")

    async def prepare(self, context):
        if context.device_id is None:
            raise DeviceError("Initialized local device required")
        if self.policy is not None:
            await self.policy.refresh(context.scope)
            self.policy.require(context)
        token, epoch = self.key_access.token_for(context), self._epoch

        async def create():
            async with self._prepare_lock:
                if not self._current(context, token, epoch):
                    raise StaleOperationError()
                if self._bundle is not None:
                    if self._bundle.token is token:
                        return
                    raise DeviceCleanupError("Previous unlock grant must retire first")
                identifier = self._endpoints.get(context.scope.server_url)
                if identifier is None:
                    raise DeviceEndpointError("Device endpoint is not configured")

                def build():
                    keys = self.key_access.provider_for(context)
                    # Separate local devices must never inherit account-wide pins.
                    # P3 validates the existing root and each path component.
                    trust_root = self.key_access.root / ("local-trust-" + context.device_id)
                    trust_root.mkdir(mode=0o700, exist_ok=True)
                    store = TrustStore(trust_root, context.scope, self.key_access.unlock_source_for(context))
                    trust = TrustResolver(store)
                    return _Bundle(context, token, epoch, DeviceIntegration(keys, trust, server_id=identifier), trust, store)

                bundle = await asyncio.to_thread(build)
                if not self._current(context, token, epoch):
                    await self._dispose(bundle)
                    raise StaleOperationError()
                self._bundle = bundle

        await asyncio.shield(self._spawn(create()))

    def _require(self, scope):
        bundle = self._bundle
        if (bundle is None or bundle.context.scope != scope or
                not self._current(bundle.context, bundle.token, bundle.epoch)):
            raise DeviceError("Current device integration is unavailable")
        return bundle

    async def _call(self, scope, operation, *, owns_adapter=False):
        bundle = self._require(scope)

        async def invoke():
            if not self._current(bundle.context, bundle.token, bundle.epoch):
                raise StaleOperationError()
            result = await operation(bundle.integration)
            if owns_adapter:
                bundle.adapters.append(result)
            if not self._current(bundle.context, bundle.token, bundle.epoch):
                raise StaleOperationError()
            return result

        task = self._spawn(invoke())
        bundle.jobs.add(task)
        task.add_done_callback(bundle.jobs.discard)
        return await asyncio.shield(task)

    async def load_identity(self, scope):
        if self.policy is not None:
            self.policy.require(self._require(scope).context)
        return await self._call(scope, lambda integration: integration.identity_provider.load_identity(scope))

    async def confirm_key(self, scope, candidate):
        if self.policy is not None and not self.policy.allowed(self._require(scope).context, candidate.user_id, candidate.device_id):
            return None
        context = self._require(scope).context
        result = await self._call(scope, lambda integration: integration.security_provider.confirm_key(scope, candidate))
        record = await self.trust_operation(context, lambda store, _: store.lookup(candidate.user_id, candidate.device_id))
        if record is not None and record.state is TrustState.KEY_CHANGED and self.trust_changed is not None:
            await self.trust_changed(context, candidate)
        return result

    async def create_adapter(self, identity, resolve_key):
        context = self._require(identity.scope).context
        original_resolve = resolve_key
        if self.policy is not None:
            self.policy.require(context)
            def resolve_key(scope, user, device):
                return original_resolve(scope, user, device) if self.policy.allowed(context, user, device) else None
        return await self._call(identity.scope,
            lambda integration: integration.security_provider.create_adapter(identity, resolve_key), owns_adapter=True)

    def transport_factory(self, settings, *, event_sink=None):
        self.validate_endpoint(settings)
        if self._context is None:
            raise DeviceError("Device login is unavailable")
        bundle = self._require(AccountScope(settings.rest_url, self._context.scope.account_id))
        if self.policy is not None:
            self.policy.require(bundle.context)
        profile = replace(settings, device_setup_timeout=DEVICE_SETUP_TIMEOUT)
        return bundle.integration.transport_factory(profile, event_sink=event_sink)

    async def trust_store(self, context):
        """Public handoff for explicit trust UI; this does not initialize its file."""
        await self.prepare(context)
        return self._require(context.scope).store

    async def trust_operation(self, context, operation):
        """Track an application-owned call to the public trust store/resolver."""
        bundle = self._require(context.scope)
        if bundle.context != context:
            raise StaleOperationError()
        return await self._call(context.scope, lambda _: operation(bundle.store, bundle.trust))

    async def close(self):
        self._closed = True
        self.retire()
        await self.drain(retry_failed=True)
