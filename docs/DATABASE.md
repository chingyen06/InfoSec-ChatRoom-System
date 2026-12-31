# 資料庫結構

PostgreSQL 16。Server 啟動時先以 SQLAlchemy `create_all` 建立缺少的資料表，再由 `app/migrations.py` 的 `SchemaMigrator` 套用尚未執行的 migration，既有資料保留，不需重建資料庫。

## schema_migrations

| 欄位 | 型別 | 說明 |
|---|---|---|
| version | integer | 主鍵，migration 版本 |
| description | text | 變更內容 |
| applied_at | timestamptz | 套用時間 |

| 版本 | 變更 |
|---|---|
| 1 | `messages` 新增 `session_id`（UUID，可為 null）與索引；唯一限制由 `(sender_device_id, recipient_device_id, sequence)` 改為 `uq_messages_device_session_sequence` |
| 2 | `messages` 新增 `delivered_at`（timestamptz，可為 null） |

多個 Server 行程同時啟動時以 PostgreSQL advisory lock 序列化 migration。

## users

| 欄位 | 型別 | 說明 |
|---|---|---|
| id | UUID | 主鍵 |
| username | varchar(64) | 唯一 |
| password_hash | varchar(255) | argon2id |
| created_at | timestamptz | |

## devices

| 欄位 | 型別 | 說明 |
|---|---|---|
| id | UUID | 主鍵 |
| user_id | UUID | FK users.id |
| name | varchar(64) | 裝置名稱 |
| x25519_public_key | text | 金鑰交換公鑰，32 bytes 標準 Base64 |
| ed25519_public_key | text | 簽章公鑰，32 bytes 標準 Base64 |
| status | varchar(16) | `active`、`revoked` |
| created_at | timestamptz | |
| revoked_at | timestamptz | 撤銷時間，未撤銷為 null |
| last_seen_at | timestamptz | 最後一次 WebSocket 連線時間 |

唯一限制：`(user_id, ed25519_public_key)`。

## login_sessions

每次登入一筆，`id` 即 JWT 的 `jti`；token 必須有對應的有效紀錄才會被接受。由 `create_all` 建立，不需要 migration；升級前核發的 token 沒有紀錄，需重新登入。

| 欄位 | 型別 | 說明 |
|---|---|---|
| id | UUID | 主鍵 |
| user_id | UUID | FK users.id，已索引 |
| created_at | timestamptz | 登入時間，延長登入的總時限由此起算 |
| expires_at | timestamptz | 到期時間，已索引；延長登入時延後，每次有人登入時刪除到期紀錄 |
| revoked_at | timestamptz | 因撤銷裝置而失效的時間，未失效為 null |

## login_session_devices

以該次登入完成裝置認證的裝置。任一裝置被撤銷後，該次登入即失效。

| 欄位 | 型別 | 說明 |
|---|---|---|
| session_id | UUID | 主鍵之一，FK login_sessions.id（ON DELETE CASCADE） |
| device_id | UUID | 主鍵之一，FK devices.id |

## device_challenges

裝置認證（[API.md](API.md#裝置認證challenge-response)）的一次性 Challenge。由 `create_all` 建立，不需要 migration。

| 欄位 | 型別 | 說明 |
|---|---|---|
| id | UUID | 主鍵，即 `challenge_id` |
| server_id | varchar(64) | 發放時的 Server 識別字串 |
| user_id | UUID | FK users.id，已索引 |
| device_id | UUID | FK devices.id，已索引 |
| connection_id | UUID | 發放時的 WebSocket 連線識別碼，已索引 |
| challenge | bytea | 32 bytes 隨機值，`octet_length(challenge) = 32`（`ck_device_challenges_length`） |
| issued_at | timestamptz | 發放時間（整秒） |
| expires_at | timestamptz | 到期時間（`issued_at` + 60 秒），已索引 |
| used_at | timestamptz | 使用或失效時間，未使用為 null |

- 消耗：`UPDATE ... SET used_at = now WHERE id = :id AND user_id/device_id/connection_id 相符 AND used_at IS NULL AND expires_at > now RETURNING ...`，單一陳述式，只有一個呼叫者會成功。
- `used_at` 同時代表「已被使用」與「因裝置撤銷而失效」。
- 到期資料在每次發放新 Challenge 時刪除（`expires_at <= now`）。

## messages

| 欄位 | 型別 | 說明 |
|---|---|---|
| id | UUID | 主鍵 |
| type | varchar(16) | `message`；`key_exchange` 僅存在於舊資料，新的金鑰協商封包不寫入 |
| version | integer | 2：端對端加密信封；1：明文，只存在於舊資料，Server 不再接受 |
| session_id | UUID | version 2 訊息所屬的 Session（UUIDv4），已建立索引；version 1 與舊資料為 null |
| sender_id | UUID | FK users.id |
| recipient_id | UUID | FK users.id |
| sender_device_id | UUID | FK devices.id，version 1 為 null |
| recipient_device_id | UUID | FK devices.id，version 1 為 null |
| ciphertext | text | 密文（含 GCM tag）的 Base64 |
| nonce | varchar(64) | 12 bytes 的 Base64 |
| sequence | numeric(20,0) | 1～2^64−1 |
| signature | text | 64 bytes 的 Base64 |
| created_at | timestamptz | 已建立索引 |
| delivered_at | timestamptz | 首次寫入收件端連線的時間，未送達與舊資料為 null |

唯一限制 `uq_messages_device_session_sequence`：`(sender_device_id, recipient_device_id, session_id, sequence)`。

## recovery_transfers

備份移轉（[API.md](API.md#備份移轉recovery-transfer-relay)）的授權與密文。由 `create_all` 建立，不需要 migration。

| 欄位 | 型別 | 說明 |
|---|---|---|
| grant_id | UUID | 主鍵 |
| user_id | UUID | FK users.id，已索引 |
| source_device_id | UUID | FK devices.id，上傳裝置，已索引 |
| target_device_id | UUID | FK devices.id，下載裝置，已索引 |
| grant_digest | varchar(64) | grant 的 SHA-256 hex，即 `ref` |
| content_digest | varchar(64) | 三個欄位的合併摘要，用於判斷重送內容是否相同 |
| size | integer | 三個欄位的總位元組數 |
| status | varchar(16) | `active`、`cancelled`、`revoked`、`expired` |
| grant、packet、snapshot | bytea | 簽署授權、HPKE 封裝、加密備份；非 `active` 時為 null |
| created_at | timestamptz | 上傳時間 |
| expires_at | timestamptz | 授權到期時間，已索引 |
| closed_at | timestamptz | 結束時間，有效時為 null |

- `ck_recovery_transfers_content`：`active` 時三個內容欄位皆須存在，其他狀態皆須為 null。
- 同帳號的上傳、取消與裝置撤銷以 `users` 資料列鎖序列化，容量檢查與撤銷不受並行請求影響。
- 背景清理定期把到期授權改為 `expired` 並清除內容，再刪除超過保留時間的紀錄。

## recovery_cancellations

上傳前取消的授權，只對取消裝置參與的授權生效；超過保留時間後刪除。

| 欄位 | 型別 | 說明 |
|---|---|---|
| grant_id | UUID | 主鍵之一 |
| device_id | UUID | 主鍵之一，FK devices.id，取消的裝置 |
| created_at | timestamptz | 已索引 |

## 關聯

```
users 1 ─── * devices
users 1 ─── * login_sessions
login_sessions * ─── * devices (login_session_devices)
devices 1 ─── * device_challenges
devices 1 ─── * recovery_transfers (source_device_id / target_device_id)
devices 1 ─── * recovery_cancellations
users 1 ─── * messages (sender_id / recipient_id)
devices 1 ─── * messages (sender_device_id / recipient_device_id)
```

## Server 不持有的資料

私鑰、Session Key、備份與歷史金鑰、明文訊息（停用 `version` 1 前的舊資料除外）與明文備份、訊息與握手的 Ed25519 簽章驗證結果、金鑰協商封包。裝置認證的 Challenge 只保存隨機值與使用狀態，不保存簽章。Server 只儲存公鑰與密文信封；金鑰協商只在記憶體保留 `session_id` 對應的裝置路由（1 小時後失效），不保留封包內容。
