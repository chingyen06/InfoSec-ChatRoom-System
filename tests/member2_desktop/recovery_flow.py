"""Three real noVNC desktops: source/new device share an account; peer is independent."""

import asyncio
from contextlib import suppress
import hashlib
import json
import os
from pathlib import Path
import secrets
import time

from playwright.async_api import async_playwright, Error as BrowserError
from tests.member2_desktop import browser_flow as base


EVIDENCE = Path('/evidence')
STEPS, CODE_LENGTHS = [], []
STAGE = 'launch'
BACKUP = 'ui-history.enc'


def stage(name):
    global STAGE
    STAGE = base.CURRENT = name
    print(json.dumps({'stage': name}), flush=True)


def passed(name):
    STEPS.append(name)
    print(json.dumps({'passed': name}), flush=True)


class Desktop(base.Desktop):
    def __init__(self, *args):
        super().__init__(*args)
        self.path = self.path.with_name('recovery-observation.json')
        self.archive_secret = secrets.token_hex(16)

    async def open(self):
        port = {'alice': 16082, 'bob': 16083, 'carol': 16084}[self.name]
        for attempt in range(8):
            try:
                await self.page.goto(f'http://localhost:{port}/vnc.html?autoconnect=true&resize=scale&reconnect=true')
                await self.page.locator('canvas').wait_for(state='visible', timeout=4000)
                await self.page.wait_for_function("document.querySelector('canvas').width >= 900", timeout=4000)
                break
            except BrowserError:
                if attempt == 7:
                    raise
                await asyncio.sleep(.5)
        await self.wait(lambda value: value['controls']['username']['visible'])

    async def select(self, peer):
        await self.tab('對方裝置')
        await self.fill('peer_entry', peer.username)
        await self.button('查找')
        value = await self.wait(lambda value: peer.device in value['peer_device_ids'])
        # Several devices may exceed this small table's viewport. Native keyboard
        # selection scrolls the intended row into view; a clipped bbox is unsafe.
        await self.click_rect(value['controls']['peer_tree'])
        await self.page.keyboard.press('Home')
        for _ in range(value['peer_device_ids'].index(peer.device)):
            await self.page.keyboard.press('ArrowDown')
        self.last_input = time.time()
        await self.wait(lambda value: value['peer_selection'] == [peer.device])
        await self.click('open_button')
        await self.wait(lambda value: value['conversations'].get(value['selected_peer'], {}).get('label') == peer.username)

    async def answer(self, yes=True):
        labels = ('Yes', '是') if yes else ('No', '否')
        value = await self.wait(lambda value: any(value['buttons'].get(label, {}).get('visible')
                                    and value['buttons'][label]['w'] > 20 for label in labels))
        await self.click_rect(next(value['buttons'][label] for label in labels if label in value['buttons']))

    async def archive(self, action):
        label = {'create': '首次建立並啟用', 'enable': '解鎖並啟用保存', 'read': '僅解鎖閱讀',
                 'lock': '停止保存並鎖定', 'rotate': '輪替副本金鑰', 'revoke': '撤銷並刪除副本'}[action]
        await self.click('archive_menu')
        value = await self.wait(lambda value: label in value['archive_choices'])
        await self.click_rect(value['archive_choices'][label])
        if action in ('create', 'enable', 'rotate', 'revoke'):
            await self.confirm()
        if action != 'lock':
            for _ in range(2 if action == 'create' else 1):
                value = await self.wait(lambda value: bool(value['simple_entries']))
                assert value['simple_entries'][0]['masked']
                await self.click_rect(value['simple_entries'][0])
                await self.page.keyboard.press('Control+A')
                await self.page.evaluate('text => navigator.clipboard.writeText(text)', self.archive_secret)
                await self.page.keyboard.press('Control+V')
                self.last_input = time.time()
                await self.wait(lambda value: value['simple_entries']
                                and value['simple_entries'][0]['length'] == len(self.archive_secret))
                await self.page.wait_for_function("() => !document.getElementById('m2-text-open').disabled")
                await self.page.evaluate("() => navigator.clipboard.writeText('')")
                await self.confirm()
        expected = {'create': 'enabled', 'enable': 'enabled', 'read': 'read_only', 'lock': 'locked',
                    'rotate': 'read_only', 'revoke': 'revoked'}[action]
        await self.wait(lambda value: value['archive_state'] == expected)

    async def backup_key(self):
        await self.click('backup_key_button')
        await self.confirm()
        await self.wait(lambda value: value['controls']['backup_key_button']['enabled']
                        and '備份專用金鑰已就緒' in value['status'])

    async def recovery(self, name=BACKUP):
        if not self.state().get('recovery'):
            await self.click('backup_button')
        value = await self.wait(lambda value: value['recovery'] and not value['recovery']['busy'])
        await self.fill_rect(value['recovery']['entry'], name)
        await self.wait(lambda value: value['recovery']['filename'] == name)

    async def recovery_click(self, key):
        value = await self.wait(lambda value: value['recovery'] and not value['recovery']['busy']
                                and value['recovery']['buttons'][key]['enabled'])
        await self.click_rect(value['recovery']['buttons'][key])

    async def recovery_result(self, text):
        return await self.wait(lambda value: value['recovery'] and not value['recovery']['busy']
                               and text in value['recovery']['result'])

    async def close_recovery(self):
        assert not self.state().get('transfer')
        await self.button('關閉')
        await self.wait(lambda value: value['recovery'] is None)

    async def open_transfer(self):
        await self.recovery()
        await self.recovery_click('transfer_button')
        await self.wait(lambda value: value['transfer'] and value['transfer']['stage'] == 'new')

    async def paste_code(self, code):
        value = await self.wait(lambda value: value['transfer'] and not value['transfer']['busy'])
        await self.click_rect(value['transfer']['input'])
        await self.page.keyboard.press('Control+A')
        await self.page.evaluate('text => navigator.clipboard.writeText(text)', code)
        await self.page.keyboard.press('Control+V')
        self.last_input = time.time()
        digest = hashlib.sha256(code.encode()).hexdigest()
        await self.wait(lambda value: value['transfer']['input_hash'] == digest)
        await self.page.wait_for_function("() => !document.getElementById('m2-text-open').disabled")

    async def code(self):
        value = await self.wait(lambda value: value['transfer'] and not value['transfer']['busy']
                                and value['transfer']['output_length'] > 0)
        expected = value['transfer']['output_hash']
        CODE_LENGTHS.append({'desktop': self.name, 'stage': value['transfer']['stage'],
                             'length': value['transfer']['output_length'], 'sha256': expected})
        await self.click_rect(value['transfer']['output'])
        await self.page.keyboard.press('Control+A')
        await self.page.evaluate("() => navigator.clipboard.writeText('before-transfer-copy')")
        await self.page.keyboard.press('Control+C')
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            code = await self.page.evaluate('() => navigator.clipboard.readText()')
            if hashlib.sha256(code.encode()).hexdigest() == expected:
                await self.page.wait_for_function("() => !document.getElementById('m2-text-open').disabled")
                return code
            await asyncio.sleep(.1)
        raise AssertionError(self.name + ': actual transfer code cannot be copied')

    async def transfer_click(self, label, code=None, *, confirm=False):
        if code is not None:
            await self.paste_code(code)
        value = await self.wait(lambda value: value['transfer'] and not value['transfer']['busy']
                                and label in value['transfer']['buttons'])
        await self.click_rect(value['transfer']['buttons'][label])
        if confirm:
            await self.answer()

    async def transfer_stage(self, expected):
        return await self.wait(lambda value: value['transfer'] and not value['transfer']['busy']
                                and value['transfer']['stage'] == expected)

    async def end_transfer(self):
        value = await self.wait(lambda value: value['transfer'] and not value['transfer']['busy'])
        await self.click_rect(value['transfer']['cancel'])
        if value['transfer']['stage'] not in ('new', 'done', 'failed', 'cancelled', 'finished'):
            await self.transfer_stage('cancelled')
            await self.click_rect(self.state()['transfer']['cancel'])
        await self.wait(lambda value: value['transfer'] is None)
        await self.close_recovery()

    async def review(self, code, source, target, *, allow=True):
        await self.transfer_click('核對指紋', code)
        value = await self.wait(lambda value: value['transfer'] and value['transfer']['stage'] == 'confirm'
                                and any('確認指紋一致並允許本次移轉' in text for text in value['modal_text']))
        text = next(text for text in value['modal_text'] if '確認指紋一致並允許本次移轉' in text)
        for expected in (source.device, target.device, *source.fingerprints, *target.fingerprints, BACKUP,
                         'SHA-256', '備份金鑰 ID', '歷史金鑰 ID', '有效至'):
            assert expected in text, 'Review omits independently checked public metadata'
        await self.answer(allow)
        return text


async def negotiate(source, target, *, reject=False):
    for actor in (source, target):
        await actor.open_transfer()
    await source.transfer_click('來源指定新裝置', target.device, confirm=True)
    await source.transfer_stage('offer')
    authority = await source.code()
    await target.transfer_click('新裝置提出請求', authority, confirm=True)
    await target.transfer_stage('challenge')
    request = await target.code()
    await source.transfer_click('來源裝置建立挑戰', request)
    await source.transfer_stage('proof')
    challenge = await source.code()
    target_review = await target.review(challenge, source, target, allow=not reject)
    if reject:
        await target.transfer_stage('cancelled')
        return
    await target.transfer_stage('receive')
    proof = await target.code()
    source_review = await source.review(proof, source, target)
    assert target_review == source_review, 'Both ends must approve identical review contents'
    await source.transfer_stage('sent')
    await target.transfer_click('下載及預覽')
    await target.transfer_stage('restore')


async def inspect_history(actor, peer, message_id, text, *, available):
    await actor.select(peer)
    await actor.tab('訊息')
    value = await actor.wait(lambda value: message_id in value['history_rows'])
    await actor.click_rect(value['history_rows'][message_id])
    if available:
        digest = hashlib.sha256(text.encode()).hexdigest()
        await actor.wait(lambda value: value['archive_displayed'] and value['details_content_hash'] == digest)
    else:
        await actor.wait(lambda value: value['details_missing_keys'])


async def main():
    assert os.environ.get('M2_RECOVERY_UI_FIXTURE') == '1'
    EVIDENCE.mkdir(exist_ok=True)
    viewers, actors = [], []
    for name, port in (('alice', 16082), ('bob', 16083), ('carol', 16084)):
        async def accept(reader, writer, host=name):
            await base.viewer_proxy(reader, writer, host)
        viewers.append(await asyncio.start_server(accept, '127.0.0.1', port))
    async with async_playwright() as toolkit:
        browser = await toolkit.chromium.launch()
        async def new_page():
            context = await browser.new_context(viewport={'width': 1400, 'height': 1020},
                                                permissions=['clipboard-read', 'clipboard-write'])
            return await context.new_page()
        for name in ('alice', 'bob', 'carol'):
            actors.append(Desktop(name, await new_page()))
        a, b, c = actors
        c.username, c.password = a.username, a.password
        try:
            async with asyncio.timeout(1200):
                stage('three-independent-devices-real-ui')
                for actor in actors:
                    await actor.open()
                    await actor.login(create=actor is not c)
                    await actor.initialize(create=True)
                    await actor.local_evidence()
                    await actor.connect()
                assert len({actor.device for actor in actors}) == 3
                assert a.username == c.username != b.username
                for actor, peer in ((a, b), (b, a), (a, c), (c, a)):
                    await actor.select(peer)
                    await actor.approve(peer)
                passed('three_real_ui_devices_same_account_target_independent_identity')

                stage('backup-and-archive-keys-via-ui')
                for actor in (a, c):
                    await actor.backup_key()
                    await actor.archive('create')
                passed('explicit_backup_keys_and_independent_archive_secrets')

                stage('capture-real-encrypted-chat')
                await a.select(b)
                await b.select(a)
                await a.prepare()
                await b.prepare()
                await a.click('handshake_button')
                await a.wait(lambda value: bool(value['active_sessions']))
                await b.wait(lambda value: bool(value['active_sessions']))
                markers = ('source historical reply ' + secrets.token_hex(5),
                           'peer historical message ' + secrets.token_hex(5))
                await a.send(b, markers[0])
                await b.send(a, markers[1])
                original = (await a.wait(lambda value: value['database'] and
                            value['database'].get('encrypted_history', {}).get('count') == 2))['database']
                assert c.state()['database']['envelopes']['count'] == 0
                message_ids = list(original['packets'])
                passed('real_bidirectional_messages_captured_as_encrypted_archive')

                stage('same-device-backup-preview-restore')
                await a.recovery()
                await a.recovery_click('backup_button')
                await a.recovery_result('加密備份已建立')
                before = a.state()['database']
                await a.recovery_click('preview_button')
                await a.recovery_result('檢查通過，尚未匯入')
                assert a.state()['database'] == before
                await a.recovery_click('restore_button')
                await a.recovery_result('同裝置恢復完成')
                assert a.state()['database']['envelopes'] == before['envelopes']
                assert a.state()['database']['outbox'] == before['outbox']
                await a.recovery_click('preview_button')
                await a.recovery_result('檢查通過，尚未匯入')
                await a.fill_rect(a.state()['recovery']['entry'], 'other.enc')
                await a.wait(lambda value: not value['recovery']['preview']
                             and not value['recovery']['buttons']['restore_button']['enabled'])
                await a.close_recovery()
                passed('same_device_preview_read_only_restore_dedup_filename_invalidates_preview')

                stage('backup-key-rotation-old-backup-remains-readable')
                await a.backup_key()
                await a.recovery()
                await a.recovery_click('preview_button')
                await a.recovery_result('檢查通過，尚未匯入')
                await a.recovery('rotated.enc')
                await a.recovery_click('backup_button')
                await a.recovery_result('加密備份已建立')
                await a.close_recovery()
                passed('backup_key_rotation_new_backup_and_old_backup_preview')

                stage('archive-lock-rejects-history-backup-unlock-recovers')
                await a.archive('lock')
                await a.recovery()
                await a.recovery_click('preview_button')
                await a.recovery_result('請檢查備份金鑰')
                assert not a.state()['recovery']['preview']
                await a.close_recovery()
                await a.archive('read')
                await a.click('stop_button')
                await a.wait(lambda value: not value['connected'] and not value['sessions'] and not value['text_hashes'])
                # Read both archive directions, using visible UI content to match IDs.
                for identifier in message_ids:
                    await a.select(b)
                    value = await a.wait(lambda value: identifier in value['history_rows'])
                    await a.click_rect(value['history_rows'][identifier])
                    value = await a.wait(lambda value: value['archive_displayed'])
                    assert value['details_content_hash'] in {hashlib.sha256(text.encode()).hexdigest() for text in markers}
                await a.connect()
                passed('archive_lock_blocks_restore_read_only_unlock_reads_without_session')

                stage('cross-device-explicit-rejection')
                for actor in (a, c):
                    await actor.page.set_viewport_size({'width': 1000, 'height': 800})
                target_before = c.state()['database']
                await negotiate(a, c, reject=True)
                assert c.state()['database'] == target_before and not c.state()['sessions']
                for actor in (a, c):
                    await actor.end_transfer()
                passed('real_target_review_rejection_imports_nothing')

                stage('cross-device-preview-then-source-cancel')
                await negotiate(a, c)
                assert c.state()['database'] == target_before and not c.state()['sessions']
                await a.end_transfer()
                await c.transfer_click('確認匯入', confirm=True)
                await c.transfer_stage('failed')
                assert c.state()['database'] == target_before
                await c.end_transfer()
                passed('real_preview_no_import_source_cancel_blocks_target_restore')

                stage('cross-device-success-real-double-review')
                await negotiate(a, c)
                assert c.state()['database'] == target_before
                await c.transfer_click('確認匯入', confirm=True)
                await c.transfer_stage('done')
                restored = (await c.wait(lambda value: value['database'] and
                            value['database']['envelopes']['count'] == 2))['database']
                assert restored['packets'] == original['packets']
                assert restored['captured'] == original['captured']
                assert restored['outbox'] == target_before['outbox']
                assert not c.state()['sessions'] and not c.state()['text_hashes']
                await a.transfer_click('完成並關閉')
                await a.transfer_stage('finished')
                for actor in (a, c):
                    await actor.end_transfer()
                # Imported history contains source-device packets; no chat trust is auto-created for Bob.
                for identifier in message_ids:
                    await c.select(b)
                    value = await c.wait(lambda value: identifier in value['history_rows'])
                    await c.click_rect(value['history_rows'][identifier])
                    value = await c.wait(lambda value: value['archive_displayed'])
                    assert value['details_content_hash'] in {hashlib.sha256(text.encode()).hexdigest() for text in markers}
                passed('cross_restore_preserves_packets_capture_times_no_session_or_outbox')

                stage('restart-original-identities-explicit-archive-unlock')
                instances = [actor.state()['instance'] for actor in actors]
                (EVIDENCE / 'restart.ready').touch()
                deadline = time.monotonic() + 180
                while not (EVIDENCE / 'restart.complete').exists():
                    assert time.monotonic() < deadline, 'Host must restart only isolated desktops'
                    await asyncio.sleep(.1)
                await browser.close()
                browser = await toolkit.chromium.launch()
                for actor, previous in zip(actors, instances):
                    actor.page = await new_page()
                    await actor.wait(lambda value: value['instance'] != previous and value['username'] is None, timeout=120)
                    await actor.open()
                    await actor.login()
                    await actor.initialize()
                    assert not actor.state()['sessions'] and not actor.state()['text_hashes']
                await c.select(b)
                identifier = message_ids[0]
                value = await c.wait(lambda value: identifier in value['history_rows'])
                await c.click_rect(value['history_rows'][identifier])
                await c.wait(lambda value: value['details_missing_keys'])
                await c.archive('read')
                await c.click_rect(c.state()['history_rows'][identifier])
                await c.wait(lambda value: value['archive_displayed'])
                assert c.state()['database']['captured'] == original['captured']
                assert c.state()['database']['outbox'] == target_before['outbox']
                passed('restart_explicit_unlock_original_device_ids_archive_no_session_restore')

                stage('archive-rotation-lock-and-terminal-revocation-ui')
                await c.archive('rotate')
                await c.click_rect(c.state()['history_rows'][identifier])
                await c.wait(lambda value: value['archive_displayed'])
                await c.archive('lock')
                await c.click_rect(c.state()['history_rows'][identifier])
                await c.wait(lambda value: value['details_missing_keys'])
                await c.archive('read')
                await c.archive('revoke')
                await c.wait(lambda value: value['database']['encrypted_history']['count'] == 0)
                await c.click_rect(c.state()['history_rows'][identifier])
                await c.wait(lambda value: value['details_missing_keys'])
                assert c.state()['database']['packets'] == original['packets']
                passed('archive_rotation_read_only_lock_and_revoke_preserve_ciphertexts')

                assert not any(actor.state()['callback_errors'] for actor in actors)
                for actor in actors:
                    folder = Path('/observations') / actor.name
                    for path in folder.rglob('*'):
                        if path.is_file():
                            data = path.read_bytes()
                            assert not any(marker.encode() in data for marker in markers), 'Persistent plaintext marker'
                passed('no_tk_callback_errors_or_plaintext_markers_in_client_data')
                (EVIDENCE / 'result.json').write_text(json.dumps({'passed': STEPS, 'failed': 0,
                    'browser': browser.version, 'codes': CODE_LENGTHS, 'packets': original['packets'],
                    'captured': original['captured'], 'target_outbox_unchanged': True,
                    'original_device_ids': [actor.device for actor in actors]}, indent=2))
        except BaseException as error:
            for actor in actors:
                with suppress(Exception):
                    await actor.page.screenshot(path=str(EVIDENCE / (actor.name + '-failure.png')))
                    (EVIDENCE / (actor.name + '-failure-observation.json')).write_text(json.dumps(actor.state()))
            (EVIDENCE / 'failure.json').write_text(json.dumps({'stage': STAGE, 'action': base.ACTION,
                'error': type(error).__name__, 'detail': str(error), 'passed': STEPS, 'codes': CODE_LENGTHS}, indent=2))
            print(json.dumps({'failed_stage': STAGE, 'error': type(error).__name__, 'detail': str(error)}), flush=True)
            return 1
        finally:
            await browser.close()
            for viewer in viewers:
                viewer.close()
                await viewer.wait_closed()
    return 0


if __name__ == '__main__':
    raise SystemExit(asyncio.run(main()))
