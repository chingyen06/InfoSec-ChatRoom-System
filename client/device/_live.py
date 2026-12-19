"""Live uses of one authenticated local binding, shared across provider instances."""

from threading import Event, Lock
from weakref import WeakSet

from client.protocol.errors import SessionKeyError
from client.protocol.messaging_adapter import MessagingAdapter


_lock = Lock()
_live = WeakSet()


class _Binding:
    def __init__(self, root, identity, close=None):
        self.root = root
        self.identity = identity
        self.stopped = Event()
        self.close = close
        with _lock:
            _live.add(self)


def _suspend(root, identity):
    with _lock:
        uses = [use for use in _live if use.root == root and use.identity == identity]
        # Mark every operation before waiting for any manager lock.
        for use in uses:
            use.stopped.set()
    for use in uses:
        if use.close is not None:
            use.close()


def _generation(path):
    info = path.lstat()
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


class _BoundAdapter(MessagingAdapter):
    def __init__(self, path, identity, signing_private_key, resolve_key):
        super().__init__(scope=identity.scope, local_device_id=identity.device_id,
                         signing_private_key=signing_private_key, resolve_key=resolve_key)
        self._path = path
        self._generation = _generation(path)
        self._binding = _Binding(path.parent.parent, identity, self.close)

    def _check_binding(self):
        try:
            if not self._binding.stopped.is_set() and self._generation == _generation(self._path):
                return
        except OSError:
            pass
        self._binding.stopped.set()
        self.close()
        raise SessionKeyError("Local device unavailable")

    def _run_bound(self, operation, *args, **kwargs):
        self._check_binding()
        result = operation(*args, **kwargs)
        self._check_binding()
        return result

    def start_handshake(self, **kwargs):
        return self._run_bound(super().start_handshake, **kwargs)

    def receive_frame(self, raw_frame):
        return self._run_bound(super().receive_frame, raw_frame)

    def encrypt_for_peer(self, **kwargs):
        return self._run_bound(super().encrypt_for_peer, **kwargs)

    def get_session_info(self, session_id):
        return self._run_bound(super().get_session_info, session_id)
