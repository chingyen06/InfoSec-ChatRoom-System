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
| GET | `/messages?peer_id=<uuid>[&device_id=<uuid>][&session_id=<uuid>][&type=message\|key_exchange]` | 是 | 200 `MessageOut[]` | 401 token 無效 |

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
  "session_id": "<uuidv4>",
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

`session_id`、`sender_device_id`、`recipient_device_id`、`sequence`、`signature` 在 `version` 1 為 `null`；`session_id` 在 migration 前的舊資料也為 `null`。欄位集合與 Member 3 `SecureMessageEnvelope.from_message_out` 相符（Header、Payload 欄位加上 `id`、`created_at`）。

### 歷史訊息

`GET /messages?peer_id=<uuid>` 回傳目前使用者與 `peer_id` 之間的雙向訊息，依時間由舊到新排序，最多最近 100 筆。`device_id` 僅回傳送出或收件裝置為該裝置的訊息；`session_id` 僅回傳該 Session 的訊息；`type` 篩選 `message` 或 `key_exchange`（`key_exchange` 只會查到舊資料，金鑰協商封包不寫入歷史）。

## WebSocket

`WS /ws?token=<token>[&device_id=<uuid>]`

- token 無效：close code `4401`。
- `device_id` 不存在、非本人或已撤銷：close code `4403`。
- 傳送 `version` 2 訊息與金鑰協商封包必須帶 `device_id`。`sender_id`、`sender_device_id` 一律取自 token 與 `device_id`，Client 不得在 frame 中提供。
- 同一使用者可同時開啟多條連線。

### 解析規則

- 只接受 text frame；binary frame 回 `invalid_message`。
- JSON 必須為物件；拒絕重複 key、浮點數、`NaN`/`Infinity`，frame 上限 131072 字元。
- `v` 必須是整數 `1`；`type` 為 `message` 或 `key_exchange`；所有物件不接受未定義欄位。
- 整數欄位（`v`、`version`、`sequence`）不接受字串或布林。
- UUID 必須是小寫、含連字號的正規格式；`session_id` 必須是 UUIDv4。
- Base64 必須是標準且正規化的編碼（重新編碼須與原字串相同）。

### 加密訊息（`type: message`）

Client 傳送（即 Member 3 `SecureMessageEnvelope.to_send_frame()`）：

```json
{
  "v": 1,
  "type": "message",
  "data": {
    "version": 2,
    "session_id": "<uuidv4>",
    "recipient_id": "<uuid>",
    "recipient_device_id": "<uuid>",
    "ciphertext": "<base64>",
    "nonce": "<base64>",
    "sequence": 1,
    "signature": "<base64>"
  }
}
```

Server 儲存後推送 `{"v": 1, "type": "message", "data": <MessageOut>}`：指定 `recipient_device_id` 時只推給該裝置的連線，否則推給收件人所有連線。

Sender Echo 是傳送者收到的同一份 `message` frame，代表 Server 已儲存（不代表收件端已收到），並提供 `id` 與 `created_at`：

| 訊息 | Echo 對象 |
|---|---|
| `version` 2 | 僅傳送裝置的連線；同帳號的其他裝置沒有該 Session，不會收到 |
| `version` 1 | 傳送者的所有連線 |

傳給自己另一台裝置的訊息，收件裝置與傳送裝置各收到一次。收件裝置離線時訊息照常儲存並回 Echo，不回錯誤；收件端由 `GET /messages` 取得，或由傳送者以相同封包重送。

欄位規則（`version` 2）：

| 欄位 | 規則 |
|---|---|
| `session_id`、`recipient_device_id`、`nonce`、`sequence`、`signature` | 必填 |
| `session_id` | 正規格式 UUIDv4 |
| `sequence` | 整數 1～2^64−1 |
| `nonce` | 解碼後 12 bytes |
| `signature` | 解碼後 64 bytes |
| `ciphertext` | 解碼後至少 16 bytes（含 GCM tag），字串長度上限 65536 |
| `recipient_device_id` | 須屬於 `recipient_id` 且為有效裝置 |

重送規則，以 `(sender_device_id, recipient_device_id, session_id, sequence)` 為鍵：

| 情況 | 結果 |
|---|---|
| 封包內容完全相同，尚未送達過收件端 | 冪等：不重複儲存，推送既有的 `MessageOut`（相同 `id`）給收件端，並回 Echo |
| 封包內容完全相同，已送達過收件端 | 冪等：不重複儲存、不再推送給收件端，只回 Echo |
| 封包內容不同 | 錯誤 `duplicate_sequence` |
| 不同 `session_id` 使用相同 `sequence` | 視為不同訊息，正常儲存 |

「送達」指 frame 已寫入至少一條收件端連線，非端對端回條；收件端可能重複收到同一封包，須以重放視窗丟棄。

明文（`version` 1）：Phase 1 的扁平格式 `{"recipient_id", "ciphertext", "nonce"}` 仍可使用，但不得帶 `session_id`、`recipient_device_id`、`sequence`、`signature`。以下情況回 `downgrade_rejected`，禁止降級為明文：

- 連線帶有 `device_id`。
- 傳送者或收件人任一方有有效裝置。

### 金鑰協商（`type: key_exchange`）

`payload` 為 Member 3 `HandshakeMessage.to_dict()`（Init、Response）或 `ConfirmationMessage.to_dict()`（Confirmation），Server 只檢查格式與路由，不驗簽、不計算金鑰，原樣轉送給指定裝置，不寫入訊息歷史。

Client 傳送：

```json
{
  "v": 1,
  "type": "key_exchange",
  "data": {
    "recipient_id": "<uuid>",
    "recipient_device_id": "<uuid>",
    "payload": { "version": 2, "type": "init", "session_id": "<uuidv4>", "...": "..." }
  }
}
```

收件裝置收到：

```json
{
  "v": 1,
  "type": "key_exchange",
  "data": {
    "sender_id": "<uuid>",
    "sender_device_id": "<uuid>",
    "recipient_id": "<uuid>",
    "recipient_device_id": "<uuid>",
    "payload": { "...": "與傳送內容相同" }
  }
}
```

送達後傳送者的該條連線收到 `{"v": 1, "type": "key_exchange_ack", "data": {"session_id": "<uuidv4>", "payload_type": "init|response|confirmation"}}`。收件裝置未連線時回 `device_offline`，封包不保留，由傳送者稍後重送。

`payload` 格式：

| `type` | 欄位 |
|---|---|
| `init` | `version`(2)、`type`、`session_id`、`initiator_user_id`、`initiator_device_id`、`responder_user_id`、`responder_device_id`、`ephemeral_public_key`(32 B)、`init_hash`(`null`)、`signature`(64 B) |
| `response` | 同 `init`，`init_hash` 為 32 B |
| `confirmation` | `version`(2)、`type`、`session_id`、`role`(`initiator`/`responder`)、`transcript_hash`(32 B)、`proof`(32 B) |

路由規則：

| `type` | 規則 |
|---|---|
| `init` | 連線身分須為 initiator、`recipient_*` 須為 responder。Server 以 `session_id` 記錄此裝置組合 1 小時；同一 `session_id` 已綁定其他裝置組合時回 `session_conflict`，相同組合重送則照常轉送 |
| `response` | 須有對應的 `init`（否則 `unknown_session`），身分欄位與記錄相同，且由 responder 送往 initiator |
| `confirmation` | 須有對應的 `init`；`role` 為 `initiator` 時須由 initiator 裝置送往 responder 裝置，`responder` 則相反 |

身分或方向不符回 `identity_mismatch`。

### 錯誤 frame

連線不會中斷：

```json
{ "v": 1, "type": "error", "code": "invalid_message", "detail": "invalid message" }
```

| code | 原因 |
|---|---|
| `invalid_message` | JSON、欄位、型別、Base64、UUID、版本或長度範圍不符 |
| `recipient_not_found` | `recipient_id` 不存在 |
| `device_not_found` | 傳送或收件裝置不存在，或不屬於對應使用者 |
| `device_revoked` | 傳送或收件裝置已撤銷 |
| `device_required` | `version` 2 訊息或金鑰協商封包，但連線未帶 `device_id` |
| `duplicate_sequence` | 相同裝置組合與 `session_id` 的 `sequence` 已用於內容不同的封包 |
| `downgrade_rejected` | 已使用端對端加密的裝置或使用者嘗試傳送明文 |
| `device_offline` | 金鑰協商的收件裝置未連線 |
| `identity_mismatch` | 金鑰協商封包的身分或方向與連線、路由不符 |
| `unknown_session` | `response` 或 `confirmation` 沒有對應的 `init` |
| `session_conflict` | `session_id` 已綁定其他裝置組合 |
| `server_error` | Server 暫時性失敗（如資料庫中斷）；封包可能已儲存，原封包重送即可 |

### Server 的信任邊界

Server 一律把 `ciphertext`、`nonce`、`signature` 與金鑰協商 `payload` 當作不透明資料儲存或轉發，只檢查格式與長度，不解密也不驗簽；不持有私鑰、Session Key 或明文。重放視窗、簽章驗證、指紋比對由 Client 負責。`version` 1 的 `ciphertext` 為明文，僅供 Phase 1 相容。

## 資料表

完整欄位與限制見 [DATABASE.md](DATABASE.md)。

| 資料表 | 說明 |
|---|---|
| users | 帳號與 argon2id 密碼雜湊 |
| devices | 使用者裝置與兩把公鑰、狀態 |
| messages | 加密訊息的密文信封 |
| schema_migrations | 已套用的 migration 版本 |

`backups` 與 Recovery 相關資料表於 Phase 4 新增。
