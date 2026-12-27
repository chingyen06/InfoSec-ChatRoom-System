import asyncio
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from app import models  # noqa: F401
from app.api import auth, devices, health, messages, recovery
from app.config import settings
from app.database import Base, database
from app.log_redaction import TokenRedactionFilter
from app.migrations import SchemaMigrator
from app.recovery_transfers import RecoveryCleaner
from app.transport_security import HttpsRequiredMiddleware

DESCRIPTION = """
端對端加密聊天室後端。Server 只儲存與轉發 `ciphertext`，不解讀內容。

## 認證
`POST /login` 取得 JWT 後，以 `Authorization: Bearer <token>` 呼叫需認證的端點。

## WebSocket：`/ws?token=<token>&device_id=<uuid>`
OpenAPI 不描述 WebSocket，完整規則見 docs/API.md。`device_id` 為已註冊且有效的裝置，加密訊息與金鑰協商必須帶入；
`sender_id`、`sender_device_id` 由連線身分提供。

裝置認證（Challenge-Response）：帶 `device_id` 的連線建立後，Server 先送 `auth_challenge`，
Client 以裝置的 Ed25519 私鑰簽署後回 `auth_proof`，收到 `auth_ok` 之前不能收發任何訊息或金鑰協商封包。
每次連線（含重連）都要重新認證；Challenge 為 32 bytes 隨機值，60 秒內有效且只能使用一次。

```json
{ "v": 1, "type": "auth_challenge", "data": { "version": 2, "purpose": "device_auth", "server_id": "<id>",
  "account_id": "<uuid>", "device_id": "<uuid>", "connection_id": "<uuidv4>", "challenge_id": "<uuidv4>",
  "challenge": "<base64 32 bytes>", "issued_at": 1893456000, "expires_at": 1893456060 } }
{ "v": 1, "type": "auth_proof", "data": { "challenge_id": "<uuidv4>", "signature": "<base64 64 bytes>" } }
```

加密訊息（Member 3 `SecureMessageEnvelope.to_send_frame()`）：

```json
{ "v": 1, "type": "message",
  "data": { "version": 2, "session_id": "<uuidv4>", "recipient_id": "<uuid>", "recipient_device_id": "<uuid>",
            "ciphertext": "<base64>", "nonce": "<base64>", "sequence": 1, "signature": "<base64>" } }
```

金鑰協商（Init / Response / Confirmation，只轉送給指定裝置，不寫入歷史）：

```json
{ "v": 1, "type": "key_exchange",
  "data": { "recipient_id": "<uuid>", "recipient_device_id": "<uuid>", "payload": { "type": "init", "...": "..." } } }
```

- 加密訊息的 Sender Echo 只回給傳送裝置。
- 相同封包重送為冪等，尚未送達過收件端時會補推；同一 `(sender_device, recipient_device, session_id, sequence)` 的不同封包回 `duplicate_sequence`。
- 不接受明文訊息（`version` 1），一律回 `downgrade_rejected`。
- token 無效或裝置認證失敗：close code `4401`；裝置無效或已撤銷：close code `4403`。
- 備份移轉授權取消或失效時，雙方裝置收到 code `recovery_cancelled` 或 `recovery_revoked`，`detail` 為 grant ID。
- 錯誤：`{"v": 1, "type": "error", "code": "<code>", "detail": "<訊息>"}`，code 見 docs/API.md。
"""

TAGS = [
    {"name": "health", "description": "服務與資料庫狀態"},
    {"name": "auth", "description": "註冊、登入與使用者查詢"},
    {"name": "devices", "description": "裝置註冊、公鑰查詢與撤銷"},
    {"name": "messages", "description": "歷史訊息查詢"},
    {"name": "recovery", "description": "跨裝置備份移轉的密文中繼"},
]

RAPIDOC_PAGE = """<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>InfoSec ChatRoom API</title>
  <script type="module" src="https://unpkg.com/rapidoc@9.3.8/dist/rapidoc-min.js"></script>
</head>
<body>
  <rapi-doc
    spec-url="/openapi.json"
    render-style="read"
    layout="column"
    theme="dark"
    show-header="false"
    allow-server-selection="false"
    schema-style="table"
  ></rapi-doc>
</body>
</html>"""


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(database.engine)
    SchemaMigrator().run(database.engine)
    cleaner = RecoveryCleaner(
        database,
        interval=settings.recovery_cleanup_interval_seconds,
        retention=settings.recovery_retention_seconds,
    )
    cleanup = asyncio.create_task(cleaner.run())
    try:
        yield
    finally:
        cleanup.cancel()
        with suppress(asyncio.CancelledError):
            await cleanup


TokenRedactionFilter.install()

app = FastAPI(
    title="InfoSec ChatRoom API",
    version="0.1.0",
    description=DESCRIPTION,
    openapi_tags=TAGS,
    lifespan=lifespan,
)
app.add_middleware(HttpsRequiredMiddleware, plaintext_hosts=settings.plaintext_hosts)
app.include_router(health.router)
app.include_router(auth.router)
app.include_router(devices.router)
app.include_router(messages.router)
app.include_router(recovery.router)


@app.get("/rapidoc", include_in_schema=False)
def rapidoc() -> HTMLResponse:
    return HTMLResponse(RAPIDOC_PAGE)
