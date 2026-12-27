"""Fast process gates backed by durable P2 intents; no trust or crypto decisions."""

from client.application.context import ApplicationContractError
from client.application.storage_work import StorageWork
from client.storage.revocations import RevocationRepository, peer_key
from client.storage.revocation_stops import StopRepository


class RevocationBlocked(ApplicationContractError):
    def __init__(self):
        super().__init__("A local security decision prevents this operation")


class RevocationPolicy:
    def __init__(self, database, stop_root):
        self.database, self.stop_root = database, stop_root
        self._states, self._failed = {}, set()
        self._locals, self._peers, self._replays = set(), set(), set()
        self._storage = StorageWork()

    async def refresh(self, scope):
        try:
            data = await self._storage.run(RevocationRepository(self.database, scope).read)
            stops = await self._storage.run(StopRepository(self.stop_root, scope).read)
            for item in stops:
                local = item["local"]
                if item["kind"] == "local":
                    data["locals"].setdefault(local, {"x_ref": item["x_ref"], "e_ref": item["e_ref"],
                        "keys": False, "metadata": False, "server": "not_requested"})
                else:
                    key = peer_key(item["user"], item["device"])
                    data["replay" if item["kind"] == "replay" else "peers"].setdefault(local, {}).setdefault(key, False)
        except BaseException:
            self._failed.add(scope)
            raise
        self._states[scope] = data
        self._failed.discard(scope)
        return data

    def block_local(self, scope, device):
        self._locals.add((scope, device))

    def block_peer(self, context, user, device, *, replay_only=False):
        (self._replays if replay_only else self._peers).add((context.scope, context.device_id, peer_key(user, device)))

    def local_denied(self, scope, device):
        return ((scope, device) in self._locals or device in self._states.get(scope, {}).get("locals", {}))

    def peer_denied(self, context, user, device):
        key = peer_key(user, device)
        return ((context.scope, context.device_id, key) in self._peers or
                key in self._states.get(context.scope, {}).get("peers", {}).get(context.device_id, {}))

    def allowed(self, context, user=None, device=None, *, replay=False):
        if context.scope not in self._states or context.scope in self._failed or self.local_denied(context.scope, context.device_id):
            return False
        if user is None:
            return True
        key = peer_key(user, device)
        return (not self.peer_denied(context, user, device) and not (replay and
            ((context.scope, context.device_id, key) in self._replays or
             key in self._states[context.scope]["replay"].get(context.device_id, {}))))

    def require(self, context):
        if not self.allowed(context):
            raise RevocationBlocked()

    async def stop(self, context, kind, user, device, *, identity=None, guard=lambda: None):
        await self._storage.run(lambda: StopRepository(self.stop_root, context.scope).add(
            kind, identity.device_id if identity else context.device_id, user, device, identity=identity, guard=guard))

    async def close(self):
        await self._storage.close()
