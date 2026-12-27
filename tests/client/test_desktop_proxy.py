"""Real browser-desktop proxy checks, required by the container test runner."""

import asyncio
import os
import struct
import time
import unittest
from urllib.error import URLError
from urllib.request import urlopen


@unittest.skipUnless(os.getenv("CHAT_CLIENT_CONTAINER") == "1", "Desktop proxy checks require the project container")
class DesktopProxyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        def wait_for_proxy():
            deadline = time.monotonic() + 5
            while True:
                try:
                    with urlopen("http://127.0.0.1:6080/vnc.html", timeout=1) as response:
                        return response.read()
                except (URLError, TimeoutError):
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(.05)

        self.page = await asyncio.to_thread(wait_for_proxy)

    async def test_browser_page_is_served_by_the_container(self):
        self.assertIn(b"noVNC", self.page)

    async def test_same_origin_websocket_reaches_the_virtual_desktop(self):
        from websockets.asyncio.client import connect

        async with connect("ws://127.0.0.1:6080/websockify", origin="http://localhost:6080", subprotocols=["binary"]) as socket:
            buffered = bytearray()

            async def read_exact(size):
                while len(buffered) < size:
                    packet = await asyncio.wait_for(socket.recv(), 2)
                    self.assertIsInstance(packet, bytes)
                    buffered.extend(packet)
                result = bytes(buffered[:size])
                del buffered[:size]
                return result

            self.assertEqual(await read_exact(12), b"RFB 003.008\n")
            await socket.send(b"RFB 003.008\n")
            count = (await read_exact(1))[0]
            self.assertIn(1, await read_exact(count))
            await socket.send(b"\x01")
            self.assertEqual(await read_exact(4), bytes(4))
            await socket.send(b"\x01")
            header = await read_exact(24)
            width, height = struct.unpack(">HH", header[:4])
            self.assertEqual((width, height), (1280, 900))
            name_length = struct.unpack(">I", header[20:24])[0]
            self.assertLess(name_length, 1024)
            await read_exact(name_length)
            # Ask for one small raw rectangle, exercising actual display output.
            await socket.send(b"\x02\x00\x00\x01" + struct.pack(">i", 0))
            await socket.send(b"\x03\x00" + struct.pack(">HHHH", 0, 0, 16, 16))
            update = await read_exact(4)
            self.assertEqual(update[0], 0)
            self.assertGreater(struct.unpack(">H", update[2:])[0], 0)
            rectangle = await read_exact(12)
            x, y, rect_width, rect_height, encoding = struct.unpack(">HHHHi", rectangle)
            self.assertEqual((x, y, encoding), (0, 0, 0))
            self.assertGreater(len(await read_exact(rect_width * rect_height * (header[4] // 8))), 0)

    async def test_foreign_browser_origin_is_rejected(self):
        from websockets.asyncio.client import connect
        from websockets.exceptions import InvalidStatus

        with self.assertRaises(InvalidStatus) as caught:
            async with connect("ws://127.0.0.1:6080/websockify", origin="https://other.example.test", subprotocols=["binary"]):
                self.fail("Foreign origin reached the local desktop")
        self.assertEqual(caught.exception.response.status_code, 403)


if __name__ == "__main__":
    unittest.main()
