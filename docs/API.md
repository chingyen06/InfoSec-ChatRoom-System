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
| POST | `/devices` | 是 | 201 `DeviceOut` | 409 公鑰已註冊、422 公鑰格式錯誤 |
| GET | `/devices` | 是 | 200 `DeviceOut[]`（自己的裝置，含已撤銷） | 401 |
| GET | `/devices/{id}` | 是 | 200 `DevicePublicOut` | 404 查無裝置 |
| DELETE | `/devices/{id}` | 是 | 200 `DeviceOut`（status=revoked） | 403 非本人裝置、404 |
| GET | `/users/{username}/devices` | 是 | 200 `DevicePublicOut[]`（僅有效裝置） | 404 查無使用者 |
| GET | `/messages?peer_id=<uuid>[&device_id=<uuid>][&type=message\|key_exchange]` | 是 | 200 `MessageOut[]` | 401 token 無效 |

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

`DeviceRegister`

```json
{ "name": "laptop", "x25519_public_key": "<base64>", "ed25519_public_key": "<base64>" }
```

`DevicePublicOut`（公鑰查詢）：`id`、`user_id`、`name`、`x25519_public_key`、`ed25519_public_key`。
`DeviceOut` 另含 `status`（`active` / `revoked`）、`created_at`、`revoked_at`、`last_seen_at`。

Server 只儲存公鑰並檢查格式，不計算也不背書指紋；指紋須由 Client 以可信管道比對。撤銷後的裝置不能連線 WebSocket、不能收發訊息，既有連線以 close code `4403` 關閉；其公鑰仍可由 `GET /devices/{id}` 查詢，供驗證舊簽章。

`MessageOut`

```json
{
  "id": "<uuid>",
  "type": "message",
  "version": 2,
  "sender_id": "<uuid>",
  "recipient_id": "<uuid>",
  "sender_device_id": "<uuid>",
  "recipient_device_id": "<uuid>",
  "ciphertext": "<base64>",
  "nonce": "<base64>",
  "sequence": 1,
  "signature": "<base64>",
  "created_at": "2026-01-01T00:00:00Z"
}
```

`sender_device_id`、`recipient_device_id`、`sequence`、`signature` 在 `version` 1 為 `null`。

### 歷史訊息

`GET /messages?peer_id=<uuid>` 回傳目前使用者與 `peer_id` 之間的雙向訊息，依時間由舊到新排序，最多最近 100 筆。`device_id` 僅回傳送出或收件裝置為該裝置的訊息；`type` 篩選 `message` 或 `key_exchange`。

## WebSocket

`WS /ws?token=<token>[&device_id=<uuid>]`

- token 無效：close code `4401`。
- `device_id` 不存在、非本人或已撤銷：close code `4403`。
- 傳送 `version` 2 訊息必須帶 `device_id`，Server 以它作為 `sender_device_id`。
- 同一使用者可同時開啟多條連線。

### Frame 格式

Client 傳送：

```json
{
  "v": 1,
  "type": "message",
  "data": {
    "version": 2,
    "recipient_id": "<uuid>",
    "recipient_device_id": "<uuid>",
    "ciphertext": "<base64>",
    "nonce": "<base64>",
    "sequence": 1,
    "signature": "<base64>"
  }
}
```

`type`：`message`（加密訊息）或 `key_exchange`（金鑰協商封包，內容為不透明字串，Server 不解讀）。兩者都儲存，收件人離線時以 `GET /messages` 取得。Phase 1 的扁平格式 `{"recipient_id", "ciphertext", "nonce"}` 仍可使用，視為 `version` 1 的 `message`。

Server 儲存後推送相同結構的 frame（`data` 為 `MessageOut`）：指定 `recipient_device_id` 時只推給該裝置的連線，否則推給收件人所有連線；另同步推送給傳送者的所有連線，傳送者以此確認已儲存並取得 `id` 與 `created_at`。

欄位規則（`version` 2）：

| 欄位 | 規則 |
|---|---|
| `recipient_device_id`、`sequence`、`signature` | 必填 |
| `nonce` | `message` 必填 |
| `sequence` | 整數 1～2^64−1；同一 (sender_device, recipient_device) 不可重複 |
| `ciphertext` | 標準 Base64，`message` 解碼後至少 16 bytes（含 GCM tag），字串長度上限 65536 |
| `recipient_device_id` | 須屬於 `recipient_id` 且為有效裝置 |

Base64 長度：

| 資料 | 原始長度 | Base64 字元數 |
|---|---:|---:|
| X25519 / Ed25519 公鑰 | 32 B | 44 |
| AES-GCM nonce | 12 B | 16 |
| Ed25519 簽章 | 64 B | 88 |

### 錯誤 frame

連線不會中斷：

```json
{ "v": 1, "type": "error", "code": "invalid_message", "detail": "invalid message" }
```

| code | 原因 |
|---|---|
| `invalid_message` | 非 JSON、欄位缺漏或長度、範圍不符 |
| `recipient_not_found` | `recipient_id` 不存在 |
| `device_not_found` | 傳送或收件裝置不存在，或不屬於對應使用者 |
| `device_revoked` | 傳送或收件裝置已撤銷 |
| `device_required` | `version` 2 訊息但連線未帶 `device_id` |
| `duplicate_sequence` | 該裝置組合已使用此 `sequence` |

### Server 的信任邊界

Server 一律把 `ciphertext`、`nonce`、`signature` 當作不透明資料儲存與轉發，只檢查格式與長度，不解密也不驗簽；不持有私鑰、Session Key 或明文。重放視窗、簽章驗證、指紋比對由 Client 負責。`version` 1 的 `ciphertext` 為明文，僅供 Phase 1 相容。

## 資料表

完整欄位與限制見 [DATABASE.md](DATABASE.md)。

| 資料表 | 說明 |
|---|---|
| users | 帳號與 argon2id 密碼雜湊 |
| devices | 使用者裝置與兩把公鑰、狀態 |
| messages | 訊息與金鑰協商封包的密文信封 |

`backups` 與 Recovery 相關資料表於 Phase 4 新增。
