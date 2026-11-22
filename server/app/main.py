from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from app import models  # noqa: F401
from app.api import auth, health, messages
from app.database import Base, database

DESCRIPTION = """
端對端加密聊天室後端。Server 只儲存與轉發 `ciphertext`，不解讀內容。

## 認證
`POST /login` 取得 JWT 後，以 `Authorization: Bearer <token>` 呼叫需認證的端點。

## WebSocket：`/ws?token=<token>`
OpenAPI 不描述 WebSocket，格式如下。

Client 傳送：

```json
{ "recipient_id": "<uuid>", "ciphertext": "<string>", "nonce": null }
```

Server 推送給收件人與傳送者的所有連線：

```json
{ "id": "<uuid>", "sender_id": "<uuid>", "recipient_id": "<uuid>",
  "ciphertext": "<string>", "nonce": null, "created_at": "<iso8601>" }
```

- token 無效：以 close code `4401` 關閉連線。
- 格式錯誤：回 `{"error": "invalid message"}`。
- 收件人不存在：回 `{"error": "recipient not found"}`。
"""

TAGS = [
    {"name": "health", "description": "服務與資料庫狀態"},
    {"name": "auth", "description": "註冊、登入與使用者查詢"},
    {"name": "messages", "description": "歷史訊息查詢"},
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
    yield


app = FastAPI(
    title="InfoSec ChatRoom API",
    version="0.1.0",
    description=DESCRIPTION,
    openapi_tags=TAGS,
    lifespan=lifespan,
)
app.include_router(health.router)
app.include_router(auth.router)
app.include_router(messages.router)


@app.get("/rapidoc", include_in_schema=False)
def rapidoc() -> HTMLResponse:
    return HTMLResponse(RAPIDOC_PAGE)
