#!/usr/bin/env python3
"""MEO Bot Edition licensing backend (stdlib only).

Run:
    python server.py

Environment is read from .env in this directory, or from real environment vars:
    BOT_TOKEN          Telegram bot token (kept ONLY on the server)
    ADMIN_USERNAME     tony2027usa (without @)
    HOST               0.0.0.0
    PORT               8787
    DATA_DIR           ./data
    AUTO_BAN_TAMPER    0 or 1
"""
from __future__ import annotations

import json
import os
import secrets
import base64
import hashlib
import hmac
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _read_env_file() -> None:
    env_path = ROOT / '.env'
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_read_env_file()
BOT_TOKEN = os.environ.get('BOT_TOKEN', '').strip()
ADMIN_USERNAME = os.environ.get('ADMIN_USERNAME', 'tony2027usa').strip().lstrip('@').lower()
HOST = os.environ.get('HOST', '0.0.0.0')
PORT = int(os.environ.get('PORT', '8787'))
DATA_DIR = Path(os.environ.get('DATA_DIR', 'data'))
if not DATA_DIR.is_absolute():
    DATA_DIR = (ROOT / DATA_DIR).resolve()
AUTO_BAN_TAMPER = os.environ.get('AUTO_BAN_TAMPER', '0').strip().lower() in ('1', 'true', 'yes', 'on')
AUTO_APPROVE_DEFAULT = os.environ.get('AUTO_APPROVE', '1').strip().lower() in ('1', 'true', 'yes', 'on')
STATE_KEY = os.environ.get('STATE_KEY', '').encode('utf-8')
TELEGRAM_API = f'https://api.telegram.org/bot{BOT_TOKEN}'

DATA_DIR.mkdir(parents=True, exist_ok=True)
STATE_FILE = DATA_DIR / 'state.json'
STATE_ENC_FILE = DATA_DIR / 'state.enc'
STATE_LOCK = threading.RLock()
STATE = {
    'telegram_offset': 0,
    'admin_chat_id': None,
    'admin_user_id': None,
    'devices': {},
    'events': [],
    'auto_approve': AUTO_APPROVE_DEFAULT,
}
if os.environ.get('ADMIN_CHAT_ID'):
    try:
        STATE['admin_chat_id'] = int(os.environ['ADMIN_CHAT_ID'])
        if os.environ.get('ADMIN_USER_ID'):
            STATE['admin_user_id'] = int(os.environ['ADMIN_USER_ID'])
    except ValueError:
        pass


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def load_state() -> None:
    global STATE
    if STATE_KEY and STATE_ENC_FILE.exists():
        try:
            raw = base64.b64decode(STATE_ENC_FILE.read_bytes())
            nonce, tag, ct = raw[:16], raw[16:48], raw[48:]
            enc_key = hashlib.sha256(STATE_KEY + b'|enc').digest()
            mac_key = hashlib.sha256(STATE_KEY + b'|mac').digest()
            if not hmac.compare_digest(tag, hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()):
                raise ValueError('bad state MAC')
            pt = bytearray(len(ct))
            counter = 0
            for off in range(0, len(ct), 32):
                block = hashlib.sha256(enc_key + nonce + counter.to_bytes(8, 'big')).digest()
                for j in range(min(32, len(ct) - off)):
                    pt[off + j] = ct[off + j] ^ block[j]
                counter += 1
            data = json.loads(bytes(pt).decode('utf-8'))
            if isinstance(data, dict):
                STATE.update(data)
                STATE.setdefault('devices', {})
                STATE.setdefault('events', [])
            return
        except Exception as exc:
            print('[state] encrypted load failed:', repr(exc), flush=True)
    if not STATE_FILE.exists():
        return
    try:
        data = json.loads(STATE_FILE.read_text(encoding='utf-8'))
        if isinstance(data, dict):
            for key, value in data.items():
                if key in ('admin_chat_id', 'admin_user_id') and value is None and STATE.get(key) is not None:
                    continue
                STATE[key] = value
            STATE.setdefault('devices', {})
            STATE.setdefault('events', [])
    except Exception as exc:  # keep the bot up even if state was manually edited badly
        print('[state] load failed:', repr(exc), flush=True)


def save_state() -> None:
    with STATE_LOCK:
        raw = json.dumps(STATE, ensure_ascii=False, indent=2).encode('utf-8')
        if STATE_KEY:
            enc_key = hashlib.sha256(STATE_KEY + b'|enc').digest()
            mac_key = hashlib.sha256(STATE_KEY + b'|mac').digest()
            nonce = os.urandom(16)
            ct = bytearray(len(raw))
            counter = 0
            for off in range(0, len(raw), 32):
                block = hashlib.sha256(enc_key + nonce + counter.to_bytes(8, 'big')).digest()
                for j in range(min(32, len(raw) - off)):
                    ct[off + j] = raw[off + j] ^ block[j]
                counter += 1
            tag = hmac.new(mac_key, nonce + bytes(ct), hashlib.sha256).digest()
            tmp = STATE_ENC_FILE.with_suffix('.tmp')
            tmp.write_bytes(base64.b64encode(nonce + tag + bytes(ct)))
            os.replace(tmp, STATE_ENC_FILE)
        else:
            tmp = STATE_FILE.with_suffix('.tmp')
            tmp.write_text(json.dumps(STATE, ensure_ascii=False, indent=2), encoding='utf-8')
            os.replace(tmp, STATE_FILE)


def add_event(text: str) -> None:
    with STATE_LOCK:
        STATE.setdefault('events', []).append({'at': now_iso(), 'text': text})
        STATE['events'] = STATE['events'][-300:]


def telegram_call(method: str, fields: dict | None = None, timeout: float = 35) -> dict:
    """Call a Bot API method. Never logs the URL (it contains the token)."""
    if not BOT_TOKEN:
        return {'ok': False, 'description': 'BOT_TOKEN is empty'}
    data = urllib.parse.urlencode(fields or {}).encode('utf-8')
    req = urllib.request.Request(f'{TELEGRAM_API}/{method}', data=data if fields is not None else None)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return json.loads(response.read().decode('utf-8', 'replace'))
    except Exception as exc:
        return {'ok': False, 'description': repr(exc)}


def admin_keyboard(device_id: str | None = None, include_unlock: bool = True) -> dict:
    rows = []
    row = []
    if device_id:
        if include_unlock:
            row.append({'text': '🔓 Unlock', 'callback_data': 'meo:unlock:' + device_id})
        row.append({'text': '⛔ Block', 'callback_data': 'meo:block:' + device_id})
        row.append({'text': '📋 Copy ID', 'copy_text': {'text': device_id}})
    if row:
        rows.append(row)
    rows.append([{'text': '⚡ Tự động duyệt: ' + ('BẬT' if STATE.get('auto_approve') else 'TẮT'),
                  'callback_data': 'meo:auto:toggle'}])
    return {'inline_keyboard': rows}


def send_admin(text: str, reply_markup: dict | None = None) -> None:
    with STATE_LOCK:
        chat_id = STATE.get('admin_chat_id')
    if chat_id is None:
        print('[admin] chưa có chat_id — hãy nhắn /start cho bot từ @' + ADMIN_USERNAME, flush=True)
        return
    fields = {'chat_id': chat_id, 'text': text[:4000], 'disable_web_page_preview': 'true'}
    if reply_markup is not None:
        fields['reply_markup'] = json.dumps(reply_markup, ensure_ascii=False)
    res = telegram_call('sendMessage', fields)
    if not res.get('ok'):
        print('[admin] send failed:', res.get('description'), flush=True)


def notify_admin_async(text: str, reply_markup: dict | None = None) -> None:
    threading.Thread(target=send_admin, args=(text, reply_markup), daemon=True).start()


def device_id_for(device: object) -> str:
    return str(device.get('device_id', ''))


def find_device(arg: str):
    """Resolve a device by fixed machine code (preferred) or exact device name."""
    arg = (arg or '').strip()
    if not arg:
        return None, 'Thiếu mã thiết bị. Ví dụ: /unlock MEO-1A2B3C4D'
    devices = STATE['devices']
    up = arg.upper()
    if up in devices:
        return devices[up], None
    exact_id = [d for k, d in devices.items() if k.upper() == up]
    if len(exact_id) == 1:
        return exact_id[0], None
    matches = [d for d in devices.values() if str(d.get('device_name', '')).casefold() == arg.casefold()]
    if len(matches) == 1:
        return matches[0], None
    if len(matches) > 1:
        return None, 'Có nhiều máy trùng tên. Hãy dùng mã máy (MEO-...).'
    return None, 'Không tìm thấy thiết bị: ' + arg


HELP_TEXT = """MEO V8.5 • BOT EDITION — hướng dẫn admin

/pending [trang] — máy chờ duyệt, có số thứ tự và nút Copy ID
/devices [trang|approved|pending|banned] — danh sách máy, có nút Copy ID
/status <mã máy> — trạng thái một máy
/unlock <mã máy> — cho phép dùng menu
/delete <mã máy> — khóa máy, gỡ patch khỏi phiên chơi
/restore <mã máy> — đưa máy về trạng thái chờ duyệt
/auto on|off — bật/tắt tự động duyệt thiết bị mới
/approveall — duyệt toàn bộ máy đang chờ

Có thể thay <mã máy> bằng tên thiết bị chính xác nếu tên không trùng.
Mã máy cố định dạng MEO-XXXXXXXXXX, ví dụ MEO-7F3A9C12E4.
Chỉ @tony2027usa được dùng các lệnh trên."""


def format_device(d: dict) -> str:
    return (
        f"{d.get('device_id')} | {d.get('device_name', '?')} | "
        f"{d.get('ios', '?')} | {d.get('model', '?')} | {d.get('status', 'pending')}"
    )


PAGE_SIZE = 8
STATUS_LABEL = {'approved': '✅ ĐÃ DUYỆT', 'pending': '⏳ CHỜ DUYỆT', 'banned': '⛔ ĐÃ CHẶN'}


def _short_time(value: str) -> str:
    try:
        dt = datetime.fromisoformat(str(value))
        return dt.astimezone().strftime('%d/%m %H:%M')
    except Exception:
        return str(value or '?')[:16]


def render_device_list(view: str = 'all', page: int = 1) -> tuple[str, dict]:
    """Numbered device list with one-tap Telegram copy buttons."""
    view = view if view in ('all', 'approved', 'pending', 'banned') else 'all'
    all_devices = list(STATE['devices'].values())
    if view == 'all':
        devices = all_devices
    else:
        devices = [d for d in all_devices if d.get('status') == view]
    devices.sort(key=lambda d: str(d.get('created_at') or ''))
    total = len(devices)
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    try:
        page = int(page)
    except Exception:
        page = 1
    page = max(1, min(page, pages))
    start = (page - 1) * PAGE_SIZE
    chunk = devices[start:start + PAGE_SIZE]
    counts = {s: sum(1 for d in all_devices if d.get('status') == s) for s in ('approved', 'pending', 'banned')}
    title = {'all': 'DANH SÁCH THIẾT BỊ', 'pending': 'THIẾT BỊ CHỜ DUYỆT',
             'approved': 'THIẾT BỊ ĐÃ DUYỆT', 'banned': 'THIẾT BỊ ĐÃ CHẶN'}[view]
    lines = [
        f'📱 {title} — Trang {page}/{pages}',
        f'Tổng: {len(all_devices)}  |  ✅ {counts["approved"]}  |  ⏳ {counts["pending"]}  |  ⛔ {counts["banned"]}',
        f'⚡ Tự động duyệt: {"BẬT" if STATE.get("auto_approve") else "TẮT"}',
        '━━━━━━━━━━━━━━━━━━',
    ]
    if not chunk:
        lines.append('(Không có thiết bị trong mục này.)')
    for idx, d in enumerate(chunk, start=start + 1):
        st = d.get('status', 'pending')
        lines.append(f'{idx}. {STATUS_LABEL.get(st, st)} — {d.get("device_name", "?")}')
        lines.append(f'   🆔 {d.get("device_id")}')
        lines.append(f'   📱 {d.get("model", "?")} | {d.get("ios", "?")}')
        tail = f'   🕒 {_short_time(d.get("created_at"))}'
        if d.get('flagged'):
            tail += ' | 🚨 flagged'
        lines.append(tail)
    rows = []
    for idx, d in enumerate(chunk, start=start + 1):
        rows.append([{'text': f'📋 Copy ID #{idx}', 'copy_text': {'text': str(d.get('device_id'))}}])
    nav = []
    if page > 1:
        nav.append({'text': '⬅️ Trang trước', 'callback_data': f'meo:page:{view}:{page - 1}'})
    if page < pages:
        nav.append({'text': 'Trang sau ➡️', 'callback_data': f'meo:page:{view}:{page + 1}'})
    if nav:
        rows.append(nav)
    rows.append([{'text': '⚡ Tự động duyệt: ' + ('BẬT' if STATE.get('auto_approve') else 'TẮT'),
                  'callback_data': 'meo:auto:toggle'}])
    return '\n'.join(lines), {'inline_keyboard': rows}


def set_status(d: dict, status: str, note: str = '') -> None:
    d['status'] = status
    d['status_changed_at'] = now_iso()
    d['note'] = note


def auto_approve_pending(actor: str = 'auto-approve') -> int:
    n = 0
    for d in STATE['devices'].values():
        if d.get('status') == 'pending':
            set_status(d, 'approved', actor)
            n += 1
    return n


def handle_admin_command(text: str) -> str | dict:
    parts = text.strip().split(None, 1)
    cmd = parts[0].split('@', 1)[0].lower().lstrip('/')
    arg = parts[1].strip() if len(parts) > 1 else ''
    if cmd in ('start', 'help'):
        return HELP_TEXT + '\n\n⚡ Tự động duyệt hiện tại: ' + ('BẬT' if STATE.get('auto_approve') else 'TẮT')
    if cmd == 'auto':
        a = arg.lower()
        if a in ('on', 'bat', 'bật', '1', 'true'):
            STATE['auto_approve'] = True
            n = auto_approve_pending('auto-approve')
            save_state()
            return f'⚡ ĐÃ BẬT TỰ ĐỘNG DUYỆT. Đã duyệt {n} máy đang chờ. Thiết bị mới sẽ tự approved.'
        if a in ('off', 'tat', 'tắt', '0', 'false'):
            STATE['auto_approve'] = False
            save_state()
            return '⚡ ĐÃ TẮT TỰ ĐỘNG DUYỆT. Thiết bị mới sẽ chờ admin bấm Unlock.'
        return '⚡ Tự động duyệt hiện tại: ' + ('BẬT' if STATE.get('auto_approve') else 'TẮT') + '\nDùng: /auto on  hoặc  /auto off'
    if cmd == 'approveall':
        n = auto_approve_pending('approveall')
        save_state()
        return f'Đã duyệt {n} thiết bị đang chờ.'
    if cmd == 'pending':
        page = int(arg) if arg.isdigit() else 1
        text, markup = render_device_list('pending', page)
        return {'text': text, 'reply_markup': markup}
    if cmd == 'devices':
        tokens = arg.lower().split()
        view = next((t for t in tokens if t in ('all', 'approved', 'pending', 'banned')), 'all')
        page = next((int(t) for t in tokens if t.isdigit()), 1)
        text, markup = render_device_list(view, page)
        return {'text': text, 'reply_markup': markup}
    if cmd == 'status':
        d, err = find_device(arg)
        return err or (format_device(d) + '\nGhi chú: ' + str(d.get('note') or '-') + '\nCờ crack: ' + str(bool(d.get('flagged'))))
    if cmd == 'unlock':
        d, err = find_device(arg)
        if err:
            return err
        set_status(d, 'approved', 'admin:' + ADMIN_USERNAME)
        save_state()
        return 'ĐÃ MỞ KHÓA ' + format_device(d)
    if cmd in ('delete', 'ban'):
        d, err = find_device(arg)
        if err:
            return err
        set_status(d, 'banned', 'admin:' + ADMIN_USERNAME)
        save_state()
        return 'ĐÃ KHÓA / GỠ PATCH ' + format_device(d)
    if cmd == 'restore':
        d, err = find_device(arg)
        if err:
            return err
        set_status(d, 'pending', 'admin:restore')
        save_state()
        return 'ĐÃ ĐƯA VỀ CHỜ DUYỆT ' + format_device(d)
    return 'Lệnh không hợp lệ. Gõ /help.'


def send_command_reply(chat_id: int, reply: str | dict) -> None:
    fields = {'chat_id': chat_id, 'disable_web_page_preview': 'true'}
    if isinstance(reply, dict):
        fields['text'] = str(reply.get('text') or '')[:4000]
        markup = reply.get('reply_markup')
        if markup is not None:
            fields['reply_markup'] = json.dumps(markup, ensure_ascii=False)
    else:
        fields['text'] = str(reply)[:4000]
    telegram_call('sendMessage', fields)


def handle_callback_query(cb: dict) -> None:
    """Inline keyboard buttons: meo:unlock:<id> / meo:block:<id>."""
    cbid = cb.get('id')
    user = cb.get('from', {})
    username = str(user.get('username') or '').lstrip('@').lower()
    with STATE_LOCK:
        known_admin = STATE.get('admin_user_id')
    is_admin = username == ADMIN_USERNAME or (known_admin is not None and user.get('id') == known_admin)
    if not is_admin:
        telegram_call('answerCallbackQuery', {'callback_query_id': cbid, 'text': 'Bạn không phải quản trị viên.', 'show_alert': 'true'})
        return
    data = str(cb.get('data') or '')
    if data == 'meo:auto:toggle':
        with STATE_LOCK:
            STATE['auto_approve'] = not bool(STATE.get('auto_approve'))
            on = bool(STATE['auto_approve'])
            n = auto_approve_pending('auto-approve') if on else 0
            save_state()
        msg = ('⚡ ĐÃ BẬT TỰ ĐỘNG DUYỆT' + (f' — đã duyệt {n} máy đang chờ.' if n else '.')) if on else '⚡ ĐÃ TẮT TỰ ĐỘNG DUYỆT.'
        telegram_call('answerCallbackQuery', {'callback_query_id': cbid, 'text': msg[:200]})
        msgobj = cb.get('message') or {}
        chat_id = (msgobj.get('chat') or {}).get('id')
        message_id = msgobj.get('message_id')
        if chat_id is not None and message_id is not None:
            old = str(msgobj.get('text') or '')
            telegram_call('editMessageText', {
                'chat_id': chat_id, 'message_id': message_id,
                'text': (old + '\n\n' + msg)[:4000], 'disable_web_page_preview': 'true',
                'reply_markup': json.dumps(admin_keyboard(None), ensure_ascii=False),
            })
        return
    parts = data.split(':')
    if len(parts) == 4 and parts[0] == 'meo' and parts[1] == 'page':
        view = parts[2] if parts[2] in ('all', 'approved', 'pending', 'banned') else 'all'
        try:
            page = int(parts[3])
        except ValueError:
            page = 1
        text, markup = render_device_list(view, page)
        msgobj = cb.get('message') or {}
        chat_id = (msgobj.get('chat') or {}).get('id')
        message_id = msgobj.get('message_id')
        telegram_call('answerCallbackQuery', {'callback_query_id': cbid, 'text': f'Trang {page}'})
        if chat_id is not None and message_id is not None:
            telegram_call('editMessageText', {
                'chat_id': chat_id, 'message_id': message_id,
                'text': text[:4000], 'disable_web_page_preview': 'true',
                'reply_markup': json.dumps(markup, ensure_ascii=False),
            })
        return
    if len(parts) != 3 or parts[0] != 'meo' or parts[1] not in ('unlock', 'block') or not parts[2].startswith('MEO-'):
        telegram_call('answerCallbackQuery', {'callback_query_id': cbid, 'text': 'Nút không hợp lệ.', 'show_alert': 'true'})
        return
    action, did = parts[1], parts[2].upper()
    with STATE_LOCK:
        d = STATE['devices'].get(did)
        if not d:
            msg = 'Không tìm thấy thiết bị ' + did
        elif action == 'unlock':
            set_status(d, 'approved', 'button:@' + ADMIN_USERNAME)
            save_state()
            msg = '✅ Đã mở khóa ' + did
        else:
            set_status(d, 'banned', 'button:@' + ADMIN_USERNAME)
            save_state()
            msg = '⛔ Đã chặn ' + did
    telegram_call('answerCallbackQuery', {'callback_query_id': cbid, 'text': msg[:200]})
    msgobj = cb.get('message') or {}
    chat_id = (msgobj.get('chat') or {}).get('id')
    message_id = msgobj.get('message_id')
    if chat_id is not None and message_id is not None:
        old = str(msgobj.get('text') or '')
        fields = {'chat_id': chat_id, 'message_id': message_id,
                  'text': (old + '\n\n' + msg)[:4000], 'disable_web_page_preview': 'true',
                  'reply_markup': json.dumps({'inline_keyboard': []})}
        telegram_call('editMessageText', fields)


def handle_telegram_update(update: dict) -> None:
    cb = update.get('callback_query')
    if cb:
        try:
            handle_callback_query(cb)
        except Exception as exc:
            print('[telegram] callback error:', repr(exc), flush=True)
        return
    msg = update.get('message') or update.get('edited_message')
    if not msg:
        return
    chat = msg.get('chat', {})
    user = msg.get('from', {})
    username = str(user.get('username') or '').lstrip('@').lower()
    user_id = user.get('id')
    text = str(msg.get('text') or '').strip()
    with STATE_LOCK:
        known_admin = STATE.get('admin_user_id')
        admin_chat_id = STATE.get('admin_chat_id')
    is_admin = username == ADMIN_USERNAME or (known_admin is not None and user_id == known_admin)
    if is_admin:
        changed = False
        with STATE_LOCK:
            if chat.get('id') is not None and STATE.get('admin_chat_id') != chat.get('id'):
                STATE['admin_chat_id'] = chat.get('id')
                changed = True
            if user_id is not None and STATE.get('admin_user_id') != user_id:
                STATE['admin_user_id'] = user_id
                changed = True
        if changed:
            save_state()
        print(f'[admin] {username or user_id}: {text}', flush=True)
    if text.startswith('/'):
        if not is_admin:
            telegram_call('sendMessage', {'chat_id': chat.get('id'), 'text': 'Bạn không phải quản trị viên.'})
            return
        reply = handle_admin_command(text)
        first_line = reply.get('text', '') if isinstance(reply, dict) else reply
        print('[reply]', first_line.splitlines()[0] if first_line else '', flush=True)
        send_command_reply(chat.get('id'), reply)
    elif is_admin and chat.get('id') == admin_chat_id:
        # Optional terse command style without slash, e.g. "unlock MEO-..."
        lower = text.lower()
        if lower.startswith(('unlock ', 'delete ', 'ban ', 'restore ', 'status ')):
            reply = handle_admin_command('/' + text)
            send_command_reply(chat.get('id'), reply)


def telegram_poll_loop() -> None:
    if not BOT_TOKEN:
        print('[telegram] BOT_TOKEN missing — polling disabled', flush=True)
        return
    print('[telegram] poller started for @' + ADMIN_USERNAME, flush=True)
    while True:
        try:
            with STATE_LOCK:
                offset = int(STATE.get('telegram_offset', 0))
            query = urllib.parse.urlencode({'timeout': 25, 'offset': offset, 'allowed_updates': '["message","callback_query"]'})
            req = urllib.request.Request(f'{TELEGRAM_API}/getUpdates?{query}')
            with urllib.request.urlopen(req, timeout=40) as response:
                payload = json.loads(response.read().decode('utf-8', 'replace'))
            if not payload.get('ok'):
                print('[telegram] getUpdates:', payload.get('description'), flush=True)
                time.sleep(2)
                continue
            for update in payload.get('result', []):
                try:
                    handle_telegram_update(update)
                except Exception as exc:
                    print('[telegram] update error:', repr(exc), flush=True)
                with STATE_LOCK:
                    STATE['telegram_offset'] = max(int(STATE.get('telegram_offset', 0)), int(update.get('update_id', 0)) + 1)
                save_state()
        except Exception as exc:
            if isinstance(exc, urllib.error.HTTPError):
                try:
                    body = exc.read().decode('utf-8', 'replace')[:300]
                except Exception:
                    body = ''
                print('[telegram] poll error:', repr(exc), body, flush=True)
            else:
                print('[telegram] poll error:', repr(exc), flush=True)
            time.sleep(2)


def read_params(handler: BaseHTTPRequestHandler) -> dict:
    length = int(handler.headers.get('Content-Length', '0') or 0)
    raw = handler.rfile.read(length) if length > 0 else b''
    ctype = (handler.headers.get('Content-Type') or '').lower()
    if 'application/json' in ctype:
        try:
            obj = json.loads(raw.decode('utf-8', 'replace') or '{}')
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}
    parsed = urllib.parse.parse_qs(raw.decode('utf-8', 'replace'), keep_blank_values=True)
    return {k: v[-1] if v else '' for k, v in parsed.items()}


class Handler(BaseHTTPRequestHandler):
    server_version = 'MEOBot/1.0'

    def log_message(self, fmt, *args):
        print('[http]', self.address_string(), fmt % args, flush=True)

    def send_json(self, code: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path in ('/', '/api/health', '/health'):
            self.send_json(200, {'ok': True, 'service': 'meo-bot', 'time': now_iso()})
        else:
            self.send_json(404, {'ok': False, 'error': 'not_found'})

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path.rstrip('/')
        p = read_params(self)
        if path == '/api/register':
            self.api_register(p)
        elif path in ('/api/status', '/api/heartbeat'):
            self.api_status(p)
        elif path == '/api/report':
            self.api_report(p)
        else:
            self.send_json(404, {'ok': False, 'error': 'not_found'})

    def api_register(self, p: dict) -> None:
        did = str(p.get('device_id') or '').strip().upper()
        if not did.startswith('MEO-') or not (4 <= len(did) <= 32):
            self.send_json(400, {'ok': False, 'message': 'invalid device_id'})
            return
        auto_approved_existing = False
        with STATE_LOCK:
            devices = STATE['devices']
            d = devices.get(did)
            new = d is None
            auto = bool(STATE.get('auto_approve'))
            if new:
                d = {
                    'device_id': did,
                    'device_name': str(p.get('device_name') or '?')[:120],
                    'ios': str(p.get('ios') or '?')[:80],
                    'model': str(p.get('model') or '?')[:80],
                    'build': str(p.get('build') or '?')[:64],
                    'token': secrets.token_urlsafe(24),
                    'status': 'approved' if auto else 'pending',
                    'created_at': now_iso(),
                    'status_changed_at': now_iso(),
                    'last_seen': now_iso(),
                    'flagged': False,
                    'tamper_count': 0,
                    'note': 'auto-approve' if auto else 'new device',
                }
                devices[did] = d
            else:
                for k in ('device_name', 'ios', 'model', 'build'):
                    if p.get(k):
                        d[k] = str(p.get(k))[:120 if k == 'device_name' else 80]
                d['last_seen'] = now_iso()
                if not d.get('token'):
                    d['token'] = secrets.token_urlsafe(24)
                if auto and d.get('status') == 'pending':
                    set_status(d, 'approved', 'auto-approve')
                    auto_approved_existing = True
            save_state()
            payload = {'ok': True, 'status': d['status'], 'token': d['token'],
                       'message': d.get('note', ''), 'device_id': did}
            name = d['device_name']
            ios = d['ios']; model = d['model']; build = d['build']
            status = d['status']
        self.send_json(200, payload)
        if new:
            add_event(f'register {did}')
            if status == 'approved':
                notify_admin_async(
                    f'⚡🆕 Thiết bị mới đã được TỰ ĐỘNG DUYỆT\n'
                    f'Mã máy: {did}\nTên thiết bị: {name}\nHệ điều hành: {ios}\nModel: {model}\nBuild: {build}\n'
                    f'Trạng thái: approved (auto)\n\nNếu không muốn máy này dùng, bấm ⛔ Block.',
                    admin_keyboard(did, include_unlock=False))
            else:
                notify_admin_async(
                    f'🆕 Thiết bị mới đăng ký\n'
                    f'Mã máy: {did}\nTên thiết bị: {name}\nHệ điều hành: {ios}\nModel: {model}\nBuild: {build}\n'
                    f'Trạng thái: {status}\n\nBấm nút bên dưới để Duyệt hoặc Chặn.',
                    admin_keyboard(did))
        elif status == 'pending':
            notify_admin_async(f'🔔 Máy đang chờ duyệt: {did} | {name} | {ios}\nBấm nút bên dưới để Duyệt hoặc Chặn.',
                               admin_keyboard(did))
        elif auto_approved_existing:
            add_event(f'auto-approve pending {did}')

    def api_status(self, p: dict) -> None:
        did = str(p.get('device_id') or '').strip().upper()
        token = str(p.get('token') or '')
        with STATE_LOCK:
            d = STATE['devices'].get(did)
            if not d or not token or not secrets.compare_digest(str(d.get('token', '')), token):
                self.send_json(403, {'ok': False, 'message': 'unknown device or bad token'})
                return
            d['last_seen'] = now_iso()
            payload = {'ok': True, 'status': d['status'], 'message': d.get('note', ''),
                       'flagged': bool(d.get('flagged')), 'server_time': now_iso()}
            save_state()
        self.send_json(200, payload)

    def api_report(self, p: dict) -> None:
        did = str(p.get('device_id') or '').strip().upper()
        token = str(p.get('token') or '')
        reason = str(p.get('reason') or 'tamper').strip()[:200]
        detail = str(p.get('detail') or '').strip()[:1000]
        with STATE_LOCK:
            d = STATE['devices'].get(did)
            if not d or not token or not secrets.compare_digest(str(d.get('token', '')), token):
                self.send_json(403, {'ok': False, 'message': 'bad token'})
                return
            d['flagged'] = True
            d['tamper_count'] = int(d.get('tamper_count', 0)) + 1
            d['last_tamper'] = now_iso()
            d['tamper_detail'] = (reason + ' | ' + detail)[:1000]
            if AUTO_BAN_TAMPER:
                set_status(d, 'banned', 'auto-ban:tamper')
            name = d['device_name']; status = d['status']; count = d['tamper_count']
            save_state()
        self.send_json(200, {'ok': True, 'status': status, 'flagged': True})
        add_event(f'tamper {did}: {reason}')
        notify_admin_async(
            f'🚨 CẢNH BÁO CRACK / TAMPER ({count})\nMã máy: {did}\nTên: {name}\nLý do: {reason}\nChi tiết: {detail}\n'
            f'Trạng thái hiện tại: {status}\nBấm ⛔ Block để chặn ngay.',
            admin_keyboard(did))


def main() -> None:
    load_state()
    print(f'[server] MEO Bot Edition API on http://{HOST}:{PORT}', flush=True)
    print(f'[server] admin=@{ADMIN_USERNAME} data={DATA_DIR}', flush=True)
    print(f'[server] auto_approve={"ON" if STATE.get("auto_approve") else "OFF"}', flush=True)
    if STATE.get('auto_approve'):
        n = auto_approve_pending('auto-approve')
        if n:
            save_state()
            print(f'[server] auto-approved {n} pending device(s)', flush=True)
    threading.Thread(target=telegram_poll_loop, daemon=True).start()
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print('\n[server] stopped', flush=True)
    finally:
        httpd.server_close()


if __name__ == '__main__':
    main()
