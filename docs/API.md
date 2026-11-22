# API 規格

Base URL：`http://localhost:${SERVER_PORT}`（預設 8000）。資料格式為 JSON，ID 為 UUID，時間為 ISO 8601（UTC）。互動式文件位於 `/docs`。

## 認證

登入後取得 JWT（預設 60 分鐘有效），需認證的端點帶入 `Authorization: Bearer <token>`。WebSocket 以 query 帶入 `?token=<token>`。

錯誤回應格式：`{"detail": "<訊息>"}`。請求格式不符時回 422。

## REST 端點

| Method | Path | 認證 | 成功 | 失敗 |
|---|---|---|---|---|
| GET | `/health` | 否 | 200 | |
| GET | `/health/db` | 否 | 200 | 503 資料庫無法連線 |
| POST | `/register` | 否 | 201 `UserOut` | 409 帳號已存在 |
| POST | `/login` | 否 | 200 `TokenResponse` | 401 帳號或密碼錯誤 |
| GET | `/users/{username}` | 是 | 200 `UserOut` | 401 token 無效、404 查無使用者 |
| GET | `/messages?peer_id=<uuid>` | 是 | 200 `MessageOut[]` | 401 token 無效 |

### 資料結構

`RegisterRequest`

```json
{ "username": "alice", "password": "password123" }
```

`username` 長度 3～64，`password` 長度 8～128。`LoginRequest` 欄位相同。

`TokenResponse`

```json
{ "access_token": "<jwt>", "token_type": "bearer" }
```

`UserOut`

```json
{ "id": "<uuid>", "username": "alice" }
```

`MessageOut`

```json
{
  "id": "<uuid>",
  "sender_id": "<uuid>",
  "recipient_id": "<uuid>",
  "ciphertext": "<string>",
  "nonce": null,
  "created_at": "2026-01-01T00:00:00Z"
}
```

### 歷史訊息

`GET /messages?peer_id=<uuid>` 回傳目前使用者與 `peer_id` 之間的雙向訊息，依時間由舊到新排序，最多最近 100 筆。

## WebSocket

`WS /ws?token=<token>`

- token 無效時，連線以 close code `4401` 關閉。
- 同一使用者可同時開啟多條連線，每條都會收到推送。

Client 傳送 `MessageSend`：

```json
{ "recipient_id": "<uuid>", "ciphertext": "<string>", "nonce": null }
```

Server 儲存後，將 `MessageOut` 推送給收件人的所有連線，並同步推送給傳送者的所有連線（傳送者以此確認訊息已儲存，並取得 `id` 與 `created_at`）。

Server 錯誤回應（連線不會中斷）：

| 訊息 | 原因 |
|---|---|
| `{"error": "invalid message"}` | 訊息格式不符 `MessageSend` |
| `{"error": "recipient not found"}` | `recipient_id` 不存在 |

收件人離線時，訊息仍會儲存，上線後以 `GET /messages` 取得。

### ciphertext 與 nonce

Server 一律把 `ciphertext` 當作不透明字串儲存與轉發。Phase 1 暫以明文放入 `ciphertext`、`nonce` 為 `null`；Phase 2 起 `ciphertext` 為 AES-GCM 密文（Base64，含 tag），`nonce` 為 Base64。

## 資料表

| 資料表 | 欄位 |
|---|---|
| users | id, username（唯一）, password_hash（argon2id）, created_at |
| devices | id, user_id, name, public_key, status, created_at |
| messages | id, sender_id, recipient_id, ciphertext, nonce, created_at |

`backups` 與 Recovery 相關資料表於 Phase 4 新增。
