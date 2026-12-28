# API 規格

Base URL：`http://localhost:${SERVER_PORT}`（預設 8000），遠端連線使用 `https://<主機>:${HTTPS_PORT}`（預設 8443）。資料格式為 JSON，ID 為 UUID，時間為 ISO 8601（UTC）。互動式文件位於 `/docs`。

## 認證

登入後取得 JWT（預設 60 分鐘有效），需認證的端點帶入 `Authorization: Bearer <token>`。WebSocket 以 query 帶入 `?token=<token>`，Server Log 會將其遮蔽為 `[REDACTED]`。

錯誤回應格式：`{"detail": "<訊息>"}`。請求格式不符時回 422。

token 在下列情況立即失效，REST 回 401，WebSocket 以 `4401` 拒絕，需重新登入：

- 曾以該 token 完成裝置認證的任一裝置被撤銷。
- 帳號撤銷任一裝置時，該 token 尚未完成過裝置認證。執行撤銷的 token 除外。

token 失效時，以同一次登入開啟的其他 WebSocket 連線一併以 `4401` 關閉，包含以其他裝置認證的連線；被撤銷裝置的連線為 `4403`。撤銷前以該登入新增的裝置仍為 `active`，需另外撤銷。

**延長登入**

token 有效 60 分鐘（`JWT_EXPIRE_MINUTES`）。使用中的 Client 以 `POST /login/refresh` 取得新 token，聊天不因到期中斷：

- 必須有以同一次登入完成裝置認證的 WebSocket 連線，否則回 403。裝置離線後，僅持有 token 者無法延長；裝置連線期間，持有同一次登入 token 者仍可延長，因此 token 外洩時應撤銷裝置。
- 新 token 屬於同一次登入（`jti` 不變），撤銷裝置時一併失效；舊 token 在原期限前仍有效。
- 從輸入密碼起算最長 720 分鐘（`LOGIN_MAX_MINUTES`），之後必須重新登入。

`JWT_SECRET` 至少 32 字元且不可為範例值，否則 Server 拒絕啟動。

**登入到期**

登入到期且未延長時，REST 回 401，以該登入開啟的 WebSocket 連線以 `4401` 關閉。延長登入後，既有連線沿用新的期限。

## 請求頻率

| 環境變數 | 預設 | 說明 |
|---|---|---|
| `LOGIN_ATTEMPTS_PER_MINUTE` | 10 | 同一來源 IP 對同一帳號每分鐘的登入次數，成功與失敗都計入 |
| `AUTH_REQUESTS_PER_MINUTE` | 60 | 同一來源 IP 每分鐘的登入與註冊合計次數 |
| `WS_FRAMES_PER_SECOND` | 20 | 同一裝置所有 WebSocket 連線合計的平均處理速率 |
| `WS_FRAME_BURST` | 200 | 同一裝置可瞬間連續送出的 frame 數 |

- 登入與註冊超過上限時回 429，並附 `Retry-After` 秒數。經 Docker 發布的 Port，Server 看到的來源可能都是同一個 Docker 閘道，此時所有使用者共用來源上限。
- WebSocket 超過上限時，Server 延後讀取，不丟棄 frame，也不回錯誤。積壓過多而無法在 20 秒內回應心跳時，連線以 `1011` 關閉；依預設值約為一次送出 600 個 frame。
- 計數存在單一 Server 行程的記憶體，重啟後歸零。

## 傳輸安全

未加密的 HTTP／WS 只接受 `Host` 為 `HTTP_ALLOWED_HOSTS` 所列名稱的請求（預設 `localhost,127.0.0.1,::1,server`，`server` 為 Compose 內部名稱）。其他主機以 HTTP 請求時回 403 `HTTPS required`，WebSocket 握手以 403 拒絕。

`Host` 可由送出請求的一方偽造，因此未加密的 Port 只能綁定 `127.0.0.1`，不可對外發布；`docker-compose.yml` 已如此設定。

此檢查在 Server 收到請求後才進行，無法保護已經送出的密碼；Client 對遠端主機必須直接使用 HTTPS／WSS。

## REST 端點

| Method | Path | 認證 | 成功 | 失敗 |
|---|---|---|---|---|
| GET | `/health` | 否 | 200 | |
| GET | `/health/db` | 否 | 200 | 503 資料庫無法連線 |
| POST | `/register` | 否 | 201 `UserOut` | 409 帳號已存在、429 嘗試次數過多 |
| POST | `/login` | 否 | 200 `TokenResponse` | 401 帳號或密碼錯誤、429 嘗試次數過多 |
| POST | `/login/refresh` | 需要，且裝置連線中 | 200 `TokenResponse` | 401 token 無效、403 沒有已認證的裝置連線 |
| GET | `/users/{username}` | 是 | 200 `UserOut` | 401 token 無效、404 查無使用者 |
| POST | `/devices` | 是 | 201 `DeviceOut` | 409 公鑰已註冊、422 公鑰格式錯誤 |
| GET | `/devices` | 是 | 200 `DeviceOut[]`（自己的裝置，含已撤銷） | 401 |
| GET | `/devices/{id}` | 是 | 200 `DevicePublicOut` | 404 查無裝置 |
| DELETE | `/devices/{id}` | 是 | 200 `DeviceOut`（status=revoked） | 403 非本人裝置、404 |
| GET | `/users/{username}/devices` | 是 | 200 `DevicePublicOut[]`（僅有效裝置） | 404 查無使用者 |
| GET | `/messages?peer_id=<uuid>[&device_id=<uuid>][&session_id=<uuid>][&type=message\|key_exchange]` | 是 | 200 `MessageOut[]` | 401 token 無效 |
| POST | `/recovery/transfers/{grant_id}` | 來源裝置 | 200 `{"ref"}` | 見[備份移轉](#備份移轉recovery-transfer-relay) |
| GET | `/recovery/transfers/{grant_id}` | 目標裝置 | 200 `RecoveryDelivery` | 同上 |
| DELETE | `/recovery/transfers/{grant_id}` | 來源或目標裝置 | 204 | 同上 |

### 資料結構

`RegisterRequest`

```json
{ "username": "alice", "password": "password123" }
```

`username` 長度 3～64，`password` 長度 8～128。`LoginRequest` 欄位相同。

`TokenResponse`

```json
{ "access_token": "<jwt>", "token_type": "bearer", "expires_in": 3600 }
```

`expires_in` 為 token 剩餘秒數。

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

Server 只儲存公鑰並檢查格式，不計算也不背書指紋；指紋須由 Client 以可信管道比對。撤銷後的裝置不能連線 WebSocket、不能收發訊息，其登入 token 立即失效，既有連線以 close code `4403` 關閉；其公鑰仍可由 `GET /devices/{id}` 查詢，供驗證舊簽章。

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

`version` 1 只存在於舊資料，其 `session_id`、`sender_device_id`、`recipient_device_id`、`sequence`、`signature` 為 `null`；`session_id` 在 migration 前的舊資料也為 `null`。欄位集合與 Member 3 `SecureMessageEnvelope.from_message_out` 相符（Header、Payload 欄位加上 `id`、`created_at`）。

### 歷史訊息

`GET /messages?peer_id=<uuid>` 回傳目前使用者與 `peer_id` 之間的雙向訊息，依時間由舊到新排序，最多最近 100 筆。`device_id` 僅回傳送出或收件裝置為該裝置的訊息；`session_id` 僅回傳該 Session 的訊息；`type` 篩選 `message` 或 `key_exchange`（`key_exchange` 只會查到舊資料，金鑰協商封包不寫入歷史）。

### 備份移轉（Recovery Transfer Relay）

來源裝置（B2）把加密備份與 HPKE 金鑰封裝交給同帳號的目標裝置（B3）。Client 實作為 `client/transport/recovery_relay.py`。

`RecoveryDelivery`（POST 請求與 GET 回應相同，不接受其他欄位）：

```json
{ "grant": "<base64>", "packet": "<base64>", "snapshot": "<base64>" }
```

| 欄位 | 內容 | 解碼後上限 |
|---|---|---|
| `grant` | 雙方簽署的授權（canonical JSON） | 16 KiB |
| `packet` | HPKE 加密金鑰封裝，由來源裝置簽署 | 16 KiB |
| `snapshot` | 加密備份 | 10 MiB |

POST 成功回傳 `{"ref": "<grant 原始 bytes 的 SHA-256 hex>"}`。

**裝置身分**

請求只帶 `Authorization: Bearer <token>`。Server 以「使用同一個 token 完成[裝置認證](#裝置認證challenge-response)、且仍在線的 WebSocket 連線」決定呼叫的裝置，因此：

- 呼叫期間必須保持已認證的 `/ws` 連線；沒有連線、尚未認證或連線已關閉時回 403。
- 每台裝置各自登入。同一個 token 同時對應多台裝置時無法判定身分，回 403。
- Server 重啟後，裝置重新完成認證即可繼續使用未過期的授權。

**上傳檢查**

1. `grant` 為 canonical JSON，欄位符合 `RecoveryTerms`，`grant_id` 與路徑相同。
2. `scope.account_id`、`source_device`、`server_id` 分別等於呼叫者帳號、呼叫裝置與本 Server 的 `SERVER_ID`。
3. 來源與目標裝置屬於同一帳號且有效，指紋與已登記公鑰相符。
4. 目標裝置與來源裝置的 Ed25519 簽章有效。
5. `issued` 不晚於現在、`expires` 尚未到，且有效期不超過 300 秒。
6. `snapshot` 的 SHA-256 等於 `backup_digest`。
7. `packet` 的 metadata（版本、suite、terms、grant 摘要）與 `grant` 一致，密文長度符合金鑰數量，來源簽章有效。

**狀態碼**

| 狀態 | 原因 |
|---|---|
| 401 | token 無效 |
| 403 | 沒有已認證的裝置連線，或帳號、裝置、Server 與授權不符 |
| 404 | GET 的 `grant_id` 尚未上傳，或紀錄已超過保留期限 |
| 408 | 上傳逾時 |
| 409 | 相同 `grant_id` 已用於不同內容 |
| 410 | 授權已過期、取消，或任一方裝置已撤銷 |
| 413 | 欄位或整個請求超過大小上限 |
| 422 | JSON、Base64、欄位、簽章、摘要、封裝 metadata 或有效期不符；`grant_id` 不是正規格式 UUIDv4 |
| 429 | 超過請求頻率（附 `Retry-After`）或帳號容量 |

**生命週期**

- 相同內容重送為冪等，回傳相同 `ref`；GET 在有效期內可重複下載。
- DELETE 為冪等。上傳前取消也會被記錄，之後以同一 `grant_id` 上傳回 410。
- 撤銷任一方裝置時，相關授權在同一個交易內失效。
- 取消、撤銷或過期後，內容自資料庫清除，只保留狀態。
- 授權狀態存於資料庫，Server 重啟後不變。

**通知**

授權因取消或撤銷而結束時，雙方裝置的在線連線各收到一次 `error` frame，`detail` 為 `grant_id`：

```json
{ "v": 1, "type": "error", "code": "recovery_cancelled", "detail": "<grant_id>" }
```

`code` 為 `recovery_cancelled` 或 `recovery_revoked`。過期不發通知，Client 依 `expires` 判斷。離線裝置不會補送，下次 GET 或 POST 會得到 410。

**限制設定**

| 環境變數 | 預設 | 說明 |
|---|---|---|
| `RECOVERY_MAX_ACTIVE_TRANSFERS` | 4 | 每帳號同時有效的授權數 |
| `RECOVERY_MAX_ACCOUNT_BYTES` | 33554432 | 每帳號有效授權的總位元組數 |
| `RECOVERY_UPLOADS_PER_MINUTE` | 10 | 每帳號每分鐘 POST 次數 |
| `RECOVERY_REQUESTS_PER_MINUTE` | 60 | 每帳號每分鐘 GET 與 DELETE 合計次數 |
| `RECOVERY_UPLOAD_TIMEOUT_SECONDS` | 30 | 接收請求內容的時限 |
| `RECOVERY_CLEANUP_INTERVAL_SECONDS` | 30 | 過期清理間隔 |
| `RECOVERY_RETENTION_SECONDS` | 86400 | 已結束紀錄的保留時間，最少 300 秒 |

請求頻率計數與連線身分存在單一 Server 行程的記憶體，不支援多個 worker。Client 只接受 HTTPS，部署時須在 Server 前終止 TLS；反向代理的請求大小上限須至少 15 MiB。

## WebSocket

`WS /ws?token=<token>[&device_id=<uuid>]`

- token 無效，或連線期間登入到期：close code `4401`。
- `device_id` 不存在、非本人或已撤銷：close code `4403`。
- 帶 `device_id` 的連線必須先完成[裝置認證](#裝置認證challenge-response)，認證失敗：close code `4401`。
- 傳送 `version` 2 訊息與金鑰協商封包必須帶 `device_id`。`sender_id`、`sender_device_id` 一律取自 token 與 `device_id`，Client 不得在 frame 中提供。
- 同一使用者可同時開啟多條連線。

### 解析規則

- 只接受 text frame；binary frame 回 `invalid_message`。
- JSON 必須為物件；拒絕重複 key、浮點數、`NaN`/`Infinity`，frame 上限 131072 字元。Docker 映像另將單一 WebSocket 訊息限制為 524288 bytes，超過時以 `1009` 關閉。
- `v` 必須是整數 `1`；`type` 為 `message` 或 `key_exchange`；所有物件不接受未定義欄位。
- 整數欄位（`v`、`version`、`sequence`）不接受字串或布林。
- UUID 必須是小寫、含連字號的正規格式；`session_id` 必須是 UUIDv4。
- Base64 必須是標準且正規化的編碼（重新編碼須與原字串相同）。

### 裝置認證（Challenge-Response）

帶 `device_id` 的連線在 WebSocket 建立後，必須用該裝置已登記的 Ed25519 私鑰證明身分，之後才能收發訊息與金鑰協商封包。每次連線（含重連）都要重新認證。不帶 `device_id` 的連線不做裝置認證，不能傳送訊息與金鑰協商封包，也收不到轉送的內容。

```
Client                                   Server
  |-- WS /ws?token=...&device_id=... ------>|  檢查 token、裝置有效（否則 4401 / 4403）
  |<------------- auth_challenge ------------|  32 bytes 隨機值，60 秒內有效，只能使用一次
  |-- auth_proof (簽章) -------------------->|  以裝置公鑰驗簽
  |<------------- auth_ok -------------------|  之後才能收發 message / key_exchange
```

認證前連線處於 pending 狀態：不會收到任何轉送的資料，送出 `auth_proof` 以外的 frame 會收到 `auth_required` 並被關閉。

**`auth_challenge`（Server → Client）**

```json
{
  "v": 1,
  "type": "auth_challenge",
  "data": {
    "version": 2,
    "purpose": "device_auth",
    "server_id": "infosec-chatroom",
    "account_id": "<uuid>",
    "device_id": "<uuid>",
    "connection_id": "<uuidv4>",
    "challenge_id": "<uuidv4>",
    "challenge": "<base64, 32 bytes>",
    "issued_at": 1893456000,
    "expires_at": 1893456060
  }
}
```

| 欄位 | 說明 |
|---|---|
| `server_id` | Server 識別字串，由環境變數 `SERVER_ID` 設定（預設 `infosec-chatroom`），用來避免簽章被拿到其他 Server 重用 |
| `account_id`、`device_id` | 連線的使用者與裝置；Client 簽章前必須確認與自己的身分相同 |
| `connection_id` | Server 為這條連線產生的 UUIDv4；Challenge 只能在這條連線上使用 |
| `challenge_id` | Challenge 的識別碼，`auth_proof` 以此指定要回應哪一個 |
| `challenge` | 密碼學安全隨機的 32 bytes，標準 Base64 |
| `issued_at`、`expires_at` | UTC 的 Unix 秒（整數）；有效期限 60 秒，環境變數 `DEVICE_CHALLENGE_TTL_SECONDS` 可調整 |

**簽署內容**

```
signing_input = b"InfoSec-ChatRoom/v2/device-auth/signature\x00" || canonical_json(data)
signature     = Ed25519.sign(device_private_key, signing_input)
```

- `data` 為 `auth_challenge` frame 的 `data` 物件，**逐欄位原樣**簽署，不得增減、不得重新排序或轉型。
- `canonical_json`：物件 key 依字母排序、不含多餘空白（`separators=(",", ":")`）、`ensure_ascii=True`、禁止浮點數與 `NaN`；與 `client/protocol/canonical.py` 的規則相同。
- 時間以整數秒表示，避免時間字串格式差異。
- 網域標籤與訊息簽章（`.../message/signature`）不同，同一把 Ed25519 金鑰在其他用途下產生的簽章不能用於裝置認證。
- 固定測試向量見 `tests/server/test_proof_verification.py::test_signing_input_matches_documented_vector`。

**`auth_proof`（Client → Server）**

```json
{ "v": 1, "type": "auth_proof", "data": { "challenge_id": "<uuidv4>", "signature": "<base64, 64 bytes>" } }
```

只接受這兩個欄位。Server 依資料庫中的紀錄重建簽署內容（`server_id`、帳號、裝置、連線都來自 Server 紀錄），Client 無法指定綁定欄位。

**`auth_ok`（Server → Client）**

```json
{ "v": 1, "type": "auth_ok", "data": { "device_id": "<uuid>", "connection_id": "<uuidv4>" } }
```

**Server 檢查（任一項不符即拒絕）**

1. 裝置存在、屬於連線的使用者且狀態為 `active`。
2. Challenge 存在，綁定的使用者、裝置、連線與目前連線完全相同。
3. Challenge 尚未使用且未過期。Server 以單一 `UPDATE ... WHERE used_at IS NULL AND expires_at > now` 原子地標記為已使用；並行送出同一個 Challenge 時只有一個會成功。
4. 簽章是該裝置已登記 Ed25519 公鑰對 `signing_input` 的有效簽章。

Challenge 在驗簽**之前**就被消耗，所以簽章錯誤也會使該 Challenge 失效，不能重試；綁定不符（例如別條連線送出）不會消耗合法連線的 Challenge。

**認證失敗**

Server 送出錯誤 frame 後關閉連線。回應刻意不區分「Challenge 不存在」「綁定不符」「已使用」「簽章錯誤」，避免洩漏資訊。

| code | close code | 原因 |
|---|---|---|
| `auth_required` | 4401 | 認證完成前送出 `auth_proof` 以外的 frame |
| `auth_failed` | 4401 | Challenge 不存在、已使用、綁定不符，簽章無效，或登入已失效 |
| `challenge_expired` | 4401 | Challenge 已過期，或 Client 在期限加 5 秒寬限內沒有回應 |
| `invalid_message` | 4401 | `auth_proof` 格式不符（含多餘欄位、簽章長度不符） |
| `device_revoked` | 4403 | 裝置在認證期間已被撤銷 |

**撤銷**

撤銷裝置時（`DELETE /devices/{id}`）：該裝置所有尚未使用的 Challenge 在同一個交易內失效；已認證與尚未認證的連線都以 close code `4403` 關閉；之後無法取得新的 Challenge；該裝置的登入 token 立即失效（見[認證](#認證)）。

**實作備註**

- 不需要新的 REST 端點：Challenge 綁定 WebSocket 的 `connection_id`，只能在連線內完成。
- Challenge 狀態存在資料表 `device_challenges`（見 [DATABASE.md](DATABASE.md)），不需要 migration，過期資料在每次發放新 Challenge 時清除。連線是否已認證只存在 Server 記憶體（`ConnectionManager`），連線結束即消失。通過認證的裝置會記錄在該次登入（`login_session_devices`），供撤銷時使 token 失效。
- 以上欄位與簽署規格是 Member 1 提出的實作，Canonical JSON、Domain Separation 標籤與 Base64 規則需與 Member 3 確認；Client 串接（Member 2）依本節實作。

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

Server 儲存後推送 `{"v": 1, "type": "message", "data": <MessageOut>}`，只推給 `recipient_device_id` 指定裝置的連線。

Sender Echo 是傳送者收到的同一份 `message` frame，代表 Server 已儲存（不代表收件端已收到），並提供 `id` 與 `created_at`。Echo 只回給傳送裝置的連線；同帳號的其他裝置沒有該 Session，不會收到。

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

Server 不接受明文訊息：`version` 1 或未帶 `version` 的訊息一律回 `downgrade_rejected`，不儲存也不轉送。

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

除[裝置認證](#裝置認證challenge-response)失敗外，連線不會中斷：

```json
{ "v": 1, "type": "error", "code": "invalid_message", "detail": "invalid message" }
```

`version` 2 訊息通過格式檢查後被拒絕或處理失敗時，另附 `ref`，內容取自該訊息：

```json
{ "v": 1, "type": "error", "code": "device_revoked", "detail": "recipient device revoked",
  "ref": { "recipient_device_id": "<uuid>", "session_id": "<uuidv4>", "sequence": 1 } }
```

- `invalid_message`、`version` 1 訊息、金鑰協商與備份移轉的錯誤不含 `ref`。
- `ref` 未經簽章，只能用來顯示哪一筆訊息失敗，不可作為信任或送達的依據。
- 不支援 `ref` 的舊版 Client 會將此 frame 視為格式錯誤，Client 與 Server 須一起更新。

| code | 原因 |
|---|---|
| `invalid_message` | JSON、欄位、型別、Base64、UUID、版本或長度範圍不符 |
| `auth_required`、`auth_failed`、`challenge_expired` | 裝置認證失敗，錯誤後連線關閉，見[裝置認證](#裝置認證challenge-response) |
| `recipient_not_found` | `recipient_id` 不存在 |
| `device_not_found` | 傳送或收件裝置不存在，或不屬於對應使用者 |
| `device_revoked` | 傳送或收件裝置已撤銷 |
| `device_required` | `version` 2 訊息或金鑰協商封包，但連線未帶 `device_id` |
| `duplicate_sequence` | 相同裝置組合與 `session_id` 的 `sequence` 已用於內容不同的封包 |
| `downgrade_rejected` | 傳送明文訊息（`version` 1），Server 不接受 |
| `device_offline` | 金鑰協商的收件裝置未連線 |
| `identity_mismatch` | 金鑰協商封包的身分或方向與連線、路由不符 |
| `unknown_session` | `response` 或 `confirmation` 沒有對應的 `init` |
| `session_conflict` | `session_id` 已綁定其他裝置組合 |
| `recovery_cancelled`、`recovery_revoked` | 備份移轉授權已取消或因裝置撤銷而失效，`detail` 為 `grant_id`，見[備份移轉](#備份移轉recovery-transfer-relay) |
| `server_error` | Server 暫時性失敗（如資料庫中斷）；封包可能已儲存，原封包重送即可 |

### Server 的信任邊界

Server 一律把 `ciphertext`、`nonce`、`signature` 與金鑰協商 `payload` 當作不透明資料儲存或轉發，只檢查格式與長度，不解密也不驗簽；不持有私鑰、Session Key 或明文。重放視窗、訊息與握手的簽章驗證、指紋比對由 Client 負責。Server 只驗證裝置認證的 `auth_proof` 與備份移轉的授權、封裝簽章，用的都是裝置已登記的 Ed25519 公鑰，目的是確認裝置身分並拒絕無效上傳；備份移轉的金鑰封裝與備份只以密文保存，Server 沒有可解密的金鑰。這些驗證不代表 Server 背書公鑰的真實性（指紋仍須由 Client 以可信管道比對）。`version` 1 為明文格式，已停用；升級前已儲存的舊訊息仍保留在資料庫。

## 資料表

完整欄位與限制見 [DATABASE.md](DATABASE.md)。

| 資料表 | 說明 |
|---|---|
| users | 帳號與 argon2id 密碼雜湊 |
| devices | 使用者裝置與兩把公鑰、狀態 |
| login_sessions、login_session_devices | 登入紀錄與通過認證的裝置，用於使 token 失效 |
| messages | 加密訊息的密文信封 |
| device_challenges | 裝置認證的一次性 Challenge 與使用狀態 |
| recovery_transfers | 備份移轉的授權狀態與密文 |
| recovery_cancellations | 上傳前取消的授權 |
| schema_migrations | 已套用的 migration 版本 |
