"""Keep DB futures alive across caller cancellation, and drain them on close."""

import asyncio

from client.application.auth import StaleOperationError


class StorageWork:
    def __init__(self):
        self._pending = set()
        self._closed = False

    def _finished(self, future):
        self._pending.discard(future)
        if not future.cancelled():
            future.exception()

    async def run(self, operation):
        if self._closed:
            raise StaleOperationError()
        future = asyncio.get_running_loop().run_in_executor(None, operation)
        self._pending.add(future)
        future.add_done_callback(self._finished)
        # Unlike directly awaiting to_thread, cancellation must not cancel the
        # asyncio future while its non-cancellable SQLite thread keeps writing.
        await asyncio.wait({future})
        return future.result()

    async def drain(self):
        while self._pending:
            await asyncio.wait(tuple(self._pending))

    async def close(self):
        self._closed = True
        await self.drain()
