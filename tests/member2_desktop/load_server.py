"""Test-only slow-directory and invalid-event edge around the unchanged Server."""

import asyncio
import hmac
import json
import os
from urllib.parse import parse_qs

from starlette.responses import JSONResponse


class Edge:
    def __init__(self):
        self.sockets = {}
        self.delays = {}
        self.last_burst = {}
        self.tasks = set()

    async def command(self, request):
        if not hmac.compare_digest(request.headers.get('x-m2-control', ''), 'disposable-ui-load-only'):
            return JSONResponse({'detail': 'denied'}, status_code=403)
        body = await request.json()
        if body.get('op') == 'delay':
            username, count = body['username'], body.get('count', 1)
            if not username.isalnum() or not 0 <= count <= 4:
                return JSONResponse({'detail': 'invalid'}, status_code=400)
            self.delays['/users/' + username + '/devices'] = {'left': count, 'active': 0, 'hits': 0}
            return JSONResponse({'configured': True})
        if body.get('op') == 'status':
            return JSONResponse({'delays': self.delays, 'burst': self.last_burst,
                                 'authenticated_devices': list(self.sockets)})
        if body.get('op') == 'invalid':
            device, count = body['device'], body['count']
            if device not in self.sockets or type(count) is not int or not 1 <= count <= 280:
                return JSONResponse({'detail': 'invalid'}, status_code=400)
            send, lock = self.sockets[device]
            self.last_burst = {'device': device, 'requested': count, 'sent': 0, 'done': False}
            stats = self.last_burst

            async def burst():
                try:
                    for _ in range(count):
                        async with lock:
                            await send({'type': 'websocket.send', 'text': '{"type":"m2_invalid_test"}'})
                        stats['sent'] += 1
                        await asyncio.sleep(.01)
                except (RuntimeError, OSError):
                    stats['socket_closed'] = True
                finally:
                    stats['done'] = True

            task = asyncio.create_task(burst())
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)
            return JSONResponse({'started': True})
        return JSONResponse({'detail': 'invalid'}, status_code=400)


class Boundary:
    def __init__(self, app, edge):
        self.app, self.edge = app, edge

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'http':
            rule = self.edge.delays.get(scope['path'])
            if rule and rule['left']:
                rule['left'] -= 1
                rule['hits'] += 1
                rule['active'] += 1
                try:
                    await asyncio.sleep(3)
                    return await self.app(scope, receive, send)
                finally:
                    rule['active'] -= 1
        if scope['type'] != 'websocket':
            return await self.app(scope, receive, send)
        device = parse_qs(scope.get('query_string', b'').decode()).get('device_id', [''])[0]
        lock, owned = asyncio.Lock(), None

        async def observe(message):
            nonlocal owned
            async with lock:
                await send(message)
            if message['type'] == 'websocket.send' and 'text' in message:
                try:
                    if json.loads(message['text']).get('type') == 'auth_ok':
                        owned = send, lock
                        self.edge.sockets[device] = owned
                except (ValueError, AttributeError):
                    pass
        try:
            return await self.app(scope, receive, observe)
        finally:
            if owned is not None and self.edge.sockets.get(device) is owned:
                self.edge.sockets.pop(device, None)


def main():
    if os.environ.get('M2_UI_LOAD_FIXTURE') != '1' or os.environ.get('POSTGRES_DB') != 'member2_desktop':
        raise SystemExit('Use only the disposable M2 UI load stack')
    from client.container.desktop_config import ROOT
    from client.container.desktop_tls import CERTIFICATE, PRIVATE_KEY, PRIVATE_ROOT, validate
    validate()
    for variable, name in (('POSTGRES_PASSWORD', 'postgres-password'), ('JWT_SECRET', 'jwt-secret')):
        os.environ[variable] = (ROOT / name).read_text(encoding='ascii')
    from app.main import app
    import uvicorn
    edge = Edge()
    app.add_route('/_m2/ui-load', edge.command, methods=['POST'])
    app.add_middleware(Boundary, edge=edge)
    uvicorn.run(app, host='0.0.0.0', port=8000, log_level='warning', access_log=False,
                ssl_certfile=str(PRIVATE_ROOT / CERTIFICATE), ssl_keyfile=str(PRIVATE_ROOT / PRIVATE_KEY))


if __name__ == '__main__':
    main()
