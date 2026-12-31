"""Bounded real noVNC activity, cancellation and receiver-budget acceptance."""

import asyncio
import hashlib
import json
import os
from pathlib import Path
import time
from types import SimpleNamespace
from urllib.request import Request, build_opener, ProxyHandler

from playwright.async_api import async_playwright
from tests.member2_desktop import browser_flow as base


EVIDENCE = Path('/evidence')
STEPS, SAMPLES = [], []
STAGE = 'launch'


class Desktop(base.Desktop):
    def __init__(self, *args):
        super().__init__(*args)
        self.path = self.path.with_name('load-observation.json')


def data_size(name):
    total = 0
    for path in (Path('/observations') / name).rglob('*'):
        if path.name in ('desktop-observation.json', 'load-observation.json') or path.suffix == '.tmp':
            continue
        try:
            if path.is_file():
                total += path.stat().st_size
        except FileNotFoundError:  # SQLite may finish a journal between stat calls.
            pass
    return total


def stage(name):
    global STAGE
    STAGE = name
    base.CURRENT = name
    print(json.dumps({'stage': name}), flush=True)


def passed(name):
    STEPS.append(name)
    print(json.dumps({'passed': name}), flush=True)


async def command(**body):
    def request():
        req = Request('https://server:8000/_m2/ui-load', data=json.dumps(body).encode(),
                      headers={'Content-Type': 'application/json', 'X-M2-Control': 'disposable-ui-load-only'})
        with build_opener(ProxyHandler({})).open(req, timeout=10) as response:
            return json.load(response)
    return await asyncio.to_thread(request)


async def edge_wait(predicate, timeout=12):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = await command(op='status')
        if predicate(value):
            return value
        await asyncio.sleep(.05)
    raise AssertionError('Test edge condition not reached: ' + STAGE)


async def search(actor, username):
    await actor.fill('peer_entry', username)
    await actor.button('查找')


async def pending_search(actor, username):
    await command(op='delay', username=username)
    await search(actor, username)
    await edge_wait(lambda value: value['delays']['/users/' + username + '/devices']['active'] == 1)


async def settle_delay(username):
    await edge_wait(lambda value: value['delays']['/users/' + username + '/devices']['active'] == 0)
    await asyncio.sleep(.5)


async def send(sender, receiver, text):
    previous = set(sender.state()['outbox_states'])
    await sender.fill('message_input', text)
    await sender.click('send_button')
    digest = hashlib.sha256(text.encode()).hexdigest()
    await receiver.wait(lambda value: digest in value['received_hashes'])
    await sender.wait(lambda value: any(key not in previous and state == 'stored'
                       for key, state in value['outbox_states'].items()))


async def handshake(a, b):
    await a.select(b)
    await b.select(a)
    await a.prepare()
    await b.prepare()
    await a.click('handshake_button')
    await a.wait(lambda value: bool(value['active_sessions']))
    await b.wait(lambda value: bool(set(value['active_sessions']) & set(a.state()['active_sessions'])))
    return set(a.state()['active_sessions'])


async def main():
    assert os.environ.get('M2_UI_LOAD_FIXTURE') == '1'
    EVIDENCE.mkdir(exist_ok=True)
    viewers, actors = [], []
    running = True
    for name, port in (('alice', 16082), ('bob', 16083)):
        async def accept(reader, writer, host=name):
            await base.viewer_proxy(reader, writer, host)
        viewers.append(await asyncio.start_server(accept, '127.0.0.1', port))
    async with async_playwright() as toolkit:
        browser = await toolkit.chromium.launch()
        for name in ('alice', 'bob'):
            context = await browser.new_context(viewport={'width': 1400, 'height': 1020},
                                                permissions=['clipboard-read', 'clipboard-write'])
            actors.append(Desktop(name, await context.new_page()))
        a, b = actors

        async def sample():
            while running:
                for actor in actors:
                    value = actor.state()
                    if value and 'metrics' in value:
                        # No form contents or plaintext in resource evidence.
                        size = data_size(actor.name)
                        SAMPLES.append({'at': time.monotonic(), 'actor': actor.name, 'stage': STAGE,
                            **value['metrics'], 'data_bytes': size,
                            'text_count': value['text_count'], 'receive_status_count': value['receive_status_count'],
                            'max_batch_events': value['max_batch_events'], 'callback_errors': value['callback_errors']})
                await asyncio.sleep(.25)

        sampler = asyncio.create_task(sample())
        try:
            async with asyncio.timeout(720):
                stage('formal-ui-setup')
                for actor in actors:
                    await actor.open()
                    await actor.login(create=True)
                    await actor.initialize(create=True)
                    await actor.local_evidence()
                    await actor.connect()
                for actor, peer in ((a, b), (b, a)):
                    await actor.select(peer)
                    await actor.approve(peer)
                original = await handshake(a, b)
                await send(a, b, 'UI-load preflight A to B')
                await send(b, a, 'UI-load preflight B to A')
                passed('formal_ui_initialization_authentication_bidirectional')

                stage('search-during-encrypted-receives')
                async def traffic(count, label):
                    for index in range(count):
                        await send(b, a, f'bounded {label} {index:02d}')
                        await asyncio.sleep(.1)

                async def searches():
                    for index in range(8):
                        target = b.username if index % 2 else 'missing' + a.username
                        await search(a, target)
                        # Incoming messages legitimately replace the shared status
                        # line. Wait for this query's persistent result instead.
                        if index % 2:
                            await a.wait(lambda value: b.device in value['rows'] and
                                         value['peer_status'].startswith(b.username + '：'))
                        else:
                            await a.wait(lambda value: value['peer_status'] == '找不到此帳號。')
                    await a.select(b)
                await asyncio.gather(traffic(16, 'search'), searches())
                assert original <= set(a.state()['active_sessions'])
                await send(a, b, 'A reply after concurrent search')
                passed('sixteen_real_messages_during_eight_searches')

                stage('conversation-switch-during-encrypted-receives')
                own = SimpleNamespace(username=a.username, device=a.device)
                await a.select(own)
                await a.wait(lambda value: len(value['conversations']) == 2)
                bob_id = next(key for key, row in a.state()['conversations'].items() if row['label'] == b.username)
                own_id = next(key for key, row in a.state()['conversations'].items() if row['label'] == a.username)
                async def switches():
                    for index in range(8):
                        target = own_id if index % 2 == 0 else bob_id
                        await a.click_rect(a.state()['conversations'][target])
                        await a.wait(lambda value: value['selected_peer'] == target)
                        if target == own_id:
                            await a.wait(lambda value: value['history_count'] == 0)
                        await asyncio.sleep(.15)
                await asyncio.gather(traffic(8, 'switch'), switches())
                await a.select(b)
                await send(a, b, 'A reply after conversation switches')
                passed('eight_real_messages_during_eight_conversation_switches')

                stage('cancel-obsolete-directory-result')
                await pending_search(a, b.username)
                await search(a, a.username)
                await a.wait(lambda value: a.device in value['rows'] and b.device not in value['rows'])
                await settle_delay(b.username)
                assert a.device in a.state()['rows'] and b.device not in a.state()['rows']
                await a.select(b)
                passed('newer_search_rejects_late_old_result')

                stage('stop-while-query-pending')
                await pending_search(a, b.username)
                await a.click('stop_button')
                await a.wait(lambda value: not value['connected'] and not value['sessions'])
                await settle_delay(b.username)
                assert not a.state()['connected'] and not a.state()['text_hashes']
                await a.connect()
                fresh = await handshake(a, b)
                assert not original & fresh
                await send(a, b, 'new session after explicit UI stop')
                passed('stop_pending_query_explicit_reconnect_new_session')

                stage('invalid-events-below-budget')
                history_before = a.state()['history_count']
                await command(op='invalid', device=a.device, count=32)
                stats = await edge_wait(lambda value: value['burst'].get('done', False))
                assert stats['burst']['sent'] == 32
                await asyncio.sleep(.5)
                assert a.state()['connected'] and a.state()['history_count'] == history_before
                await send(b, a, 'valid message after rejected invalid events')
                passed('thirty_two_invalid_events_folded_without_disconnect')

                stage('invalid-events-hit-existing-budget')
                await command(op='invalid', device=a.device, count=260)
                await a.wait(lambda value: not value['connected'] and '接收異常或待處理事件過多' in value['connection_status'])
                stats = await edge_wait(lambda value: value['burst'].get('done', False))
                assert 224 <= stats['burst']['sent'] <= 260
                assert not a.state()['text_hashes'] and not a.state()['sessions']
                assert not a.state()['controls']['send_button']['enabled']
                assert b.state()['connected']
                (EVIDENCE / 'rejection-boundary.json').write_text(json.dumps(stats['burst']))
                await a.page.screenshot(path=str(EVIDENCE / 'alice-overloaded.png'))
                await a.connect()
                await handshake(a, b)
                await send(b, a, 'explicit recovery after receiver overload')
                passed('existing_256_rejection_budget_stops_only_affected_runtime')

                stage('logout-account-switch-with-pending-query')
                await pending_search(a, b.username)
                alice_name, alice_password = a.username, a.password
                await a.click('logout_button')
                await a.wait(lambda value: value['username'] is None and not value['text_hashes'] and not value['sessions'])
                a.username, a.password = b.username, b.password
                await a.login()
                await settle_delay(b.username)
                assert not a.state()['rows'] and not a.state()['history_count'] and not a.state()['outbox_states']
                assert a.state()['device'] is None and not a.state()['text_hashes']
                await a.click('logout_button')
                await a.wait(lambda value: value['username'] is None)
                a.username, a.password = alice_name, alice_password
                await a.login()
                await a.initialize()
                await a.connect()
                await handshake(a, b)
                await send(a, b, 'original account explicit unlock and fresh session')
                passed('logout_switch_account_discards_pending_old_results')

                stage('window-close-with-pending-query')
                await pending_search(a, b.username)
                (EVIDENCE / 'close.ready').touch()
                deadline = time.monotonic() + 180
                marker = Path('/observations/alice/window-close.json')
                while not marker.exists():
                    assert time.monotonic() < deadline, 'Host must send normal WM_DELETE_WINDOW'
                    await asyncio.sleep(.1)
                assert not json.loads(marker.read_text())['callback_errors']
                await asyncio.sleep(1)
                assert b.state()['connected'] and not b.state()['callback_errors']
                passed('normal_window_close_while_directory_pending')

                assert SAMPLES and not any(row['callback_errors'] for row in SAMPLES)
                assert max(row['text_count'] for row in SAMPLES) <= 64
                assert max(row['receive_status_count'] for row in SAMPLES) <= 256
                assert max(row['max_batch_events'] for row in SAMPLES) <= 256
                passed('bounded_ui_caches_and_no_tk_callback_errors')
                (EVIDENCE / 'result.json').write_text(json.dumps({'passed': STEPS, 'failed': 0,
                    'browser': browser.version, 'device_ids': [a.device, b.device],
                    'traffic': {'concurrent_search_messages': 16, 'concurrent_switch_messages': 8,
                                'searches': 8, 'switches': 8, 'invalid_prefix': 32, 'invalid_burst_max': 260}}, indent=2))
        except BaseException as error:
            for actor in actors:
                try:
                    await actor.page.screenshot(path=str(EVIDENCE / (actor.name + '-failure.png')))
                except Exception:
                    pass
            (EVIDENCE / 'failure.json').write_text(json.dumps({'stage': STAGE, 'action': base.ACTION,
                'error': type(error).__name__, 'detail': str(error), 'passed': STEPS}, indent=2))
            print(json.dumps({'failed_stage': STAGE, 'error': type(error).__name__, 'detail': str(error)}), flush=True)
            return 1
        finally:
            running = False
            await sampler
            (EVIDENCE / 'resources.json').write_text(json.dumps(SAMPLES))
            await browser.close()
            for viewer in viewers:
                viewer.close()
                await viewer.wait_closed()
    return 0


if __name__ == '__main__':
    raise SystemExit(asyncio.run(main()))
