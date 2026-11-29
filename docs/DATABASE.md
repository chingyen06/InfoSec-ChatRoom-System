# 資料庫結構

PostgreSQL 16，由 SQLAlchemy 於 Server 啟動時以 `create_all` 建立。尚未使用 migration 工具，資料表結構變更後開發環境須重建資料庫：

```powershell
docker compose down -v
docker compose up -d --build
```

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

## messages

| 欄位 | 型別 | 說明 |
|---|---|---|
| id | UUID | 主鍵 |
| type | varchar(16) | `message`、`key_exchange` |
| version | integer | 1：Phase 1 明文；2：端對端加密信封 |
| sender_id | UUID | FK users.id |
| recipient_id | UUID | FK users.id |
| sender_device_id | UUID | FK devices.id，version 1 為 null |
| recipient_device_id | UUID | FK devices.id，version 1 為 null |
| ciphertext | text | 密文（含 GCM tag）或金鑰協商封包的 Base64 |
| nonce | varchar(64) | 12 bytes 的 Base64 |
| sequence | numeric(20,0) | 1～2^64−1 |
| signature | text | 64 bytes 的 Base64 |
| created_at | timestamptz | 已建立索引 |

唯一限制：`(sender_device_id, recipient_device_id, sequence)`。

## 關聯

```
users 1 ─── * devices
users 1 ─── * messages (sender_id / recipient_id)
devices 1 ─── * messages (sender_device_id / recipient_device_id)
```

## Server 不持有的資料

私鑰、Session Key、明文訊息、Ed25519 簽章驗證結果。Server 只儲存公鑰與密文信封。
