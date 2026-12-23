// Native browser IME/paste -> existing noVNC Unicode key events.
// Text is never stored, logged, or sent to a separate HTTP service.
import UI from './app/ui.js';
import keysyms from './core/input/keysymdef.js';
import KeyTable from './core/input/keysym.js';

const style = document.createElement('style');
style.textContent = `
 #m2-text-open { position:fixed;right:12px;bottom:12px;z-index:10000;
   border:1px solid #b8d5cc;border-radius:8px;padding:10px 15px;
   background:#fff;color:#125a4c;font:600 15px system-ui;cursor:pointer }
 #m2-text-open:disabled { color:#666;cursor:default }
 #m2-text-dialog { max-width:540px;width:calc(100% - 56px);border:1px solid #adc8c0;
   border-radius:12px;padding:22px;background:#fff;color:#172c32;font:15px/1.7 system-ui }
 #m2-text-dialog::backdrop { background:#172c3270 }
 #m2-text-dialog h2 { font-size:20px;margin:0 0 10px }
 #m2-text-dialog textarea { width:100%;min-height:135px;box-sizing:border-box;
   font:16px/1.6 system-ui;padding:10px;border:1px solid #96ada6;border-radius:6px }
 #m2-text-dialog button { font:inherit;padding:7px 13px;margin:10px 8px 0 0;cursor:pointer }
 #m2-text-status { min-height:1.7em;color:#315c50 }
 #m2-clipboard-status { position:fixed;right:12px;bottom:60px;z-index:10001;
   max-width:400px;padding:8px 12px;border-radius:6px;background:#fff;color:#174a3e;
   font:14px/1.5 system-ui;box-shadow:0 1px 8px #0003 }
 #m2-clipboard-status:empty { display:none }
`;
document.head.append(style);

const open = document.createElement('button');
open.id = 'm2-text-open';
open.type = 'button';
open.textContent = '中文輸入／貼上';
open.disabled = true;
const dialog = document.createElement('dialog');
dialog.id = 'm2-text-dialog';
dialog.setAttribute('aria-labelledby', 'm2-text-title');
// All markup is fixed. User text is read only from textarea.value.
dialog.innerHTML = `<h2 id="m2-text-title">中文輸入／貼上</h2>
 <p>先在桌面中點選要輸入的訊息或指紋欄位，再於此處使用本機輸入法或貼上文字。</p>
 <label for="m2-text-value">要輸入的文字（一次最多 4000 字）</label>
 <textarea id="m2-text-value" autocomplete="off" autocapitalize="off" spellcheck="false"></textarea>
 <p>這裡只輸入文字，不會送出訊息；回到程式後請按「送出訊息」。請勿在此輸入密碼或解鎖密語。</p>
 <div id="m2-text-status" role="status" aria-live="polite"></div>
 <button id="m2-text-apply" type="button">輸入至程式</button>
 <button id="m2-text-cancel" type="button">取消</button>`;
document.body.append(open, dialog);
const clipboardStatus = document.createElement('output');
clipboardStatus.id = 'm2-clipboard-status';
clipboardStatus.setAttribute('role', 'status');
document.body.append(clipboardStatus);
const text = dialog.querySelector('textarea');
const apply = dialog.querySelector('#m2-text-apply');
const cancel = dialog.querySelector('#m2-text-cancel');
const status = dialog.querySelector('#m2-text-status');
let composing = false;
let sending = false;
let connection = null;
let copyOnly = false;
let clipboardOperation = null;
let clipboardTimer = null;
let toastTimer = null;
const CLIPBOARD_PREFIX = 'M2CB1:';

function toast(message) {
    clearTimeout(toastTimer);
    clipboardStatus.textContent = message;
    toastTimer = setTimeout(() => { clipboardStatus.textContent = ''; }, 6000);
}
function finishClipboard(message) {
    clearTimeout(clipboardTimer);
    if (clipboardOperation) clipboardOperation.canvas.style.pointerEvents = clipboardOperation.pointerEvents;
    clipboardOperation = null;
    if (message) toast(message);
    controls();
}
function shortcut(active, letter) {
    active.sendKey(KeyTable.XK_Control_L, 'ControlLeft', false);
    active.sendKey(KeyTable.XK_Control_R, 'ControlRight', false);
    active.sendKey(KeyTable.XK_Control_L, 'ControlLeft', true);
    active.sendKey(keysyms.lookup(letter.codePointAt(0)), 'Key' + letter.toUpperCase());
    active.sendKey(KeyTable.XK_Control_L, 'ControlLeft', false);
}
function manualCopy(value) {
    if (dialog.open) return;
    clear();
    copyOnly = true;
    text.readOnly = true;
    text.value = value;
    dialog.querySelector('h2').textContent = '複製到本機';
    status.textContent = '瀏覽器未允許自動寫入剪貼簿，請在已選取文字上按 Ctrl+C。';
    dialog.showModal();
    text.focus();
    text.select();
    controls();
}
async function clipboardReceived(event) {
    const operation = clipboardOperation;
    // noVNC's EventTargetMixin calls listeners with this=RFB; currentTarget is null.
    if (!operation || operation.rfb !== this || !connected() || UI.rfb !== operation.rfb) return;
    const raw = event.detail.text;
    if (typeof raw !== 'string' || !raw.startsWith(CLIPBOARD_PREFIX) || raw.length > 48256) return;
    let data;
    try { data = JSON.parse(raw.slice(CLIPBOARD_PREFIX.length)); } catch { return; }
    if (!data || typeof data !== 'object' || data.v !== 1 || typeof data.text !== 'string' || Array.from(data.text).length > 4000 ||
        typeof data.nonce !== 'string' || !/^[0-9a-f]{32}$/.test(data.nonce)) return;
    if (operation.kind === 'paste' && data.kind === 'paste_applied' && data.nonce === operation.nonce) {
        finishClipboard('已貼上至選取的欄位。');
    } else if (operation.kind === 'copy' && data.kind === 'copy' && !operation.received) {
        operation.received = true;
        try {
            await navigator.clipboard.writeText(data.text);
            if (clipboardOperation === operation) finishClipboard('已複製到本機剪貼簿。');
        } catch {
            if (clipboardOperation === operation) {
                finishClipboard();
                manualCopy(data.text);
            }
        }
    }
}

document.addEventListener('keydown', async (event) => {
    if (!(event.target instanceof HTMLCanvasElement) || !connected()) return;
    if (clipboardOperation) {
        event.preventDefault();
        event.stopImmediatePropagation();
        if (event.key === 'Escape') finishClipboard('已取消剪貼簿操作；請先確認欄位內容。');
        return;
    }
    const key = event.key.toLowerCase();
    if (!event.ctrlKey || event.altKey || event.shiftKey || !['c', 'v'].includes(key)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    const operation = {kind: key === 'c' ? 'copy' : 'paste', rfb: UI.rfb,
        canvas: event.target, pointerEvents: event.target.style.pointerEvents};
    clipboardOperation = operation;
    event.target.style.pointerEvents = 'none';
    controls();
    toast(key === 'c' ? '正在複製…' : '正在貼上…');
    // x11vnc defers its first clipboard notification after a new connection.
    clipboardTimer = setTimeout(() => finishClipboard('剪貼簿未完成；請先選取文字／可編輯欄位，並允許瀏覽器剪貼簿權限。'), 20000);
    if (key === 'c') {
        shortcut(operation.rfb, 'c');
        return;
    }
    operation.rfb.sendKey(KeyTable.XK_Control_L, 'ControlLeft', false);
    operation.rfb.sendKey(KeyTable.XK_Control_R, 'ControlRight', false);
    try {
        const value = (await navigator.clipboard.readText()).replace(/\r\n?/g, '\n');
        if (clipboardOperation !== operation || UI.rfb !== operation.rfb || !connected()) return;
        if (Array.from(value).length > 4000 || value.includes('\0')) {
            finishClipboard('一次最多貼上 4000 字，且不可包含空字元。');
            return;
        }
        const nonce = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('');
        operation.nonce = nonce;
        const envelope = CLIPBOARD_PREFIX + JSON.stringify({nonce, v: 1, kind: 'paste', text: value})
            .replace(/[\u007f-\uffff]/g, ch => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'));
        operation.rfb.clipboardPasteFrom(envelope);
        shortcut(operation.rfb, 'v');
        clearTimeout(clipboardTimer);
        clipboardTimer = setTimeout(() => finishClipboard('尚未確認貼上；請確認選取的是可編輯文字欄位。'), 20000);
    } catch {
        if (clipboardOperation === operation) finishClipboard('瀏覽器未允許讀取剪貼簿；請允許權限，或使用「中文輸入／貼上」。');
    }
}, true);

function connected() {
    return UI.connected && UI.rfb && !UI.rfb.viewOnly;
}
function controls() {
    open.disabled = !connected() || sending || !!clipboardOperation;
    apply.disabled = !connected() || composing || sending || copyOnly || !text.value;
    cancel.disabled = sending;
    text.disabled = sending;
}
function clear() {
    text.value = '';
    composing = false;
    copyOnly = false;
    text.readOnly = false;
    dialog.querySelector('h2').textContent = '中文輸入／貼上';
    status.textContent = '';
    controls();
}
function disconnected() {
    finishClipboard();
    dialog.close();
    clear();
}
open.addEventListener('click', () => {
    clear();
    if (!connected()) return;
    dialog.showModal();
    text.focus();
});
cancel.addEventListener('click', () => dialog.close());
dialog.addEventListener('cancel', (event) => {
    if (sending) event.preventDefault();
});
dialog.addEventListener('close', clear);
text.addEventListener('input', controls);
text.addEventListener('compositionstart', () => { composing = true; controls(); });
text.addEventListener('compositionend', () => { composing = false; controls(); });
window.addEventListener('pagehide', disconnected);

apply.addEventListener('click', async () => {
    if (!connected() || composing || sending || copyOnly || !text.value) return;
    const value = text.value.replace(/\r\n?/g, '\n');
    const characters = Array.from(value);
    if (characters.length > 4000 || /[\x00-\x09\x0b\x0c\x0e-\x1f\x7f]/.test(value)) {
        status.textContent = '一次最多 4000 字；請移除 Tab 或其他控制字元後重試。';
        return;
    }
    const active = UI.rfb;
    sending = true;
    controls();
    status.textContent = '正在輸入，請稍候…';
    try {
        for (const character of characters) {
            if (!connected() || UI.rfb !== active || !dialog.open) throw new Error('disconnected');
            const symbol = character === '\n' ? KeyTable.XK_Return : keysyms.lookup(character.codePointAt(0));
            active.sendKey(symbol);
            await new Promise(resolve => setTimeout(resolve, 5));
        }
        dialog.close();
        active.focus();
    } catch {
        text.value = '';
        status.textContent = '連線已改變；部分文字可能已輸入，請先核對程式內容，不會自動重試。';
    } finally {
        sending = false;
        controls();
    }
});

// UI creates a new RFB object after reconnection. Pending text never follows it.
setInterval(() => {
    if (connection !== UI.rfb) {
        if (connection) {
            connection.removeEventListener('disconnect', disconnected);
            connection.removeEventListener('clipboard', clipboardReceived);
        }
        disconnected();
        connection = UI.rfb;
        if (connection) {
            connection.addEventListener('disconnect', disconnected);
            connection.addEventListener('clipboard', clipboardReceived);
        }
    }
    controls();
}, 300);
