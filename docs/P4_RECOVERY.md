# P4 Secure Data Recovery 模組設計與交接文件

本文件說明 Member 4（P4）負責的 **Secure Data Recovery 獨立核心 MVP**，包含已完成範圍、測試與 CLI demo 指令、資料格式、金鑰與安全邊界，以及與 Member 1（P1）、Member 2（P2）、Member 3（P3）的整合介面交接規格。

---

## 1. 已完成與尚待整合的功能

### 已完成（P4 獨立核心 MVP）

- **資料模型與驗證（`client/recovery/models.py`）**：
  - 保留 Phase 1 `MessageOut` 全部欄位（`id`、`sender_id`、`recipient_id`、`ciphertext`、`nonce`、`created_at`），允許 `nonce` 為 `None`。
  - 預留 `extensions: dict[str, Any]` 保存未來欄位（避免靜默丟失資料），並驗證 UUID、含時區 ISO-8601 時間（統一轉為 UTC）與可確定性序列化之 JSON 值。
  - 將 `ciphertext` 視為不透明字串，不在 P4 解讀聊天明文。
- **可替換協定介面（`client/recovery/interfaces.py`）**：
  - `MessageRepository`、`BackupStorage`、`BackupCipher`、`BackupKeyProvider`、`RemoteMessageSource`、`RecoveryAuthorizer`。
- **本地 SQLite 參考實作（`client/recovery/adapters/sqlite_repository.py`）**：
  - 僅作為 P4 參考實作與 demo/測試工具，並非強制 P2 採用的正式資料庫。
  - 提供一致性快照、依 ID 查詢、帳號隔離、去重、內容衝突偵測與單一交易 rollback。
- **加密備份（`client/recovery/backup.py`、`adapters/aesgcm_cipher.py`、`adapters/local_storage.py`）**：
  - 使用 AES-256-GCM 搭配 256-bit 備份專用金鑰與每次隨機 12-byte nonce。
  - 以確定性編碼的 header 作為 AAD 驗證，保留完整 16-byte GCM authentication tag。
  - 採用同目錄暫存檔 + `fsync` + `os.replace` 原子替換寫入；解密後的完整快照不會寫入暫存檔。
  - 強制路徑安全檢查、檔案大小上限與訊息筆數上限。`LocalFileBackupStorage` 的 `backup_ref` 採白名單：必須是**單一扁平檔名**（不支援子目錄），1–128 字元、僅限小寫 `[a-z0-9._-]`、不得以 `.` 開頭或結尾，並拒絕 Windows 保留裝置名（`con`、`nul`、`com1`、`lpt1`… 含加副檔名形式）。藉此排除路徑穿越、磁碟機／UNC 路徑、NTFS 替代資料流（`x.enc:ads`）與 Windows 檔名別名（`x.enc.`、`x.enc `、大小寫）。讀取時只接受硬連結數為 1 的一般檔案（拒絕 symlink、junction、硬連結、目錄、FIFO），以 `O_NOFOLLOW`／`O_NONBLOCK`（POSIX）開檔，並以 `lstat`／`fstat` 比對偵測檢查與開檔之間的檔案替換。`backup_ref` 不支援子目錄，`base_dir` 若在建構後被刪除，下次寫入會自動重建。
- **同裝置恢復與請求狀態管理（`client/recovery/recovery.py`）**：
  - 依序驗證檔案大小 → envelope 格式與版本 → 取得對應金鑰 → AEAD 解密驗證 → 檢查 owner 與全部訊息 → 去重／衝突檢查 → 單一交易匯入。
  - 支援 `dry_run=True` 不改動資料庫；重複恢復具冪等性；不刪除本地原有但備份未收錄的訊息。
  - 區分 `SAME_DEVICE` 與 `CROSS_DEVICE` 流程；未接上正式 P3 `RecoveryAuthorizer` 時，跨裝置請求永遠無法進入 `AUTHORIZED`。
- **同步核心（`client/recovery/sync.py`）**：
  - `SyncManager` 支援分頁抓取、重疊頁面訊息去重、錯誤中斷不推進 checkpoint、單一交易提交頁面與 checkpoint。
  - `RemoteMessagePage` 會將 `messages` 實體化為 tuple（避免 generator 被驗證步驟耗盡而靜默遺失訊息），並驗證 `next_cursor`、`has_more`、`is_complete_history` 型別；`has_more=True` 卻沒有可前進的 `next_cursor` 時拋出 `SyncError`。
  - 後端新增 `MessageOut` 欄位時（例如 `device_id`），已同步訊息若**只有 `extensions` 不同**，同步會保留本地版本並把 ID 記錄於 `SyncResult.extensions_divergent`，不會中止同步；新訊息則完整保存新欄位。核心欄位（sender／recipient／ciphertext／nonce／created_at）不同仍視為衝突並整批拒絕。
  - 另提供 `RecentMessagesOnlySource` 對應目前後端 `GET /messages?peer_id=<uuid>` 行為，明確標示 `is_complete_history=False`（僅取得最近訊息，非完整歷史同步）。
- **獨立測試與 CLI Demo（`tests/recovery/`、`client/recovery/cli.py`）**：
  - 提供 `python -m client.recovery.cli demo` 單機示範與完整正／負向自動化測試。

### 尚待整合（非本次獨立 MVP 範圍）

1. **P3 正式安全金鑰儲存（`BackupKeyProvider`）**：跨程序持久化保護、OS Keystore / 安全金鑰衍生，以及歷史聊天解密所需的會話金鑰管理。
2. **P3 跨裝置授權與安全金鑰移轉（`RecoveryAuthorizer`）**：新裝置或金鑰遺失情境的正式裝置授權驗證與加密金鑰移轉協定。
3. **P1 完整歷史分頁與雲端備份 API**：穩定的同步游標／分頁查詢端點，以及雲端加密備份儲存端點（P4 可透過 `BackupStorage` adapter 接入）。
4. **P2 正式本地資料庫與 UI 整合**：P2 實作正式 `MessageRepository` adapter 並於 UI 串接備份、恢復與同步流程。

---

## 2. 安裝、測試與 CLI Demo 指令

在專案根目錄執行（Python 3.12+ 相容；本機若使用 `.venv` 請改用 `.\.venv\Scripts\python.exe`）：

```powershell
# 安裝 P4 相依套件（不覆蓋其他人既有 requirements）
python -m pip install -r client/recovery/requirements.txt

# 執行 P4 全部自動化測試
python -m pytest tests/recovery -q

# 執行獨立 CLI demo（僅使用系統暫存目錄與記憶體暫時性 demo 金鑰）
python -m client.recovery.cli demo
```

跨裝置移轉需要 `cryptography` 49 以上，舊版仍可聊天，但無法移轉。Server 固定使用 46.0.7，兩者請安裝在不同的虛擬環境。
執行正式 Client 請安裝 `client/requirements-member2.txt`。共用的 `client/requirements.txt` 須保留較寬的範圍，因為驗收映像會將它與 Server 套件一起安裝。

---

## 3. 模組呼叫範例（供 P2 整合參考）

```python
from pathlib import Path
import uuid

from client.recovery import (
    AccountContext,
    AesGcmBackupCipher,
    BackupManager,
    LocalFileBackupStorage,
    RecoveryManager,
    RecoveryRequestManager,
    SQLiteMessageRepository,  # 示範用；正式環境請改為 P2 的 MessageRepository
)

account = AccountContext(
    account_id=uuid.UUID("11111111-1111-4111-8111-111111111111"),
    device_id="device-01",
)

repo = SQLiteMessageRepository(Path("./local_cache.db"))
storage = LocalFileBackupStorage(Path("./backups"))
cipher = AesGcmBackupCipher()
# 正式環境必須注入 P3 提供的 BackupKeyProvider；未注入時會拋出 BackupKeyError
# key_provider = ...

backup_mgr = BackupManager(repo, storage, cipher=cipher, key_provider=key_provider)
recovery_mgr = RecoveryManager(repo, storage, cipher=cipher, key_provider=key_provider)
request_mgr = RecoveryRequestManager()  # 未傳入正式 RecoveryAuthorizer 時，跨裝置恢復預設拒絕

# 1. 建立加密備份
backup_result = backup_mgr.create_backup(account, "alice-latest.enc")

# 2. 同裝置 dry-run 檢查
dry = recovery_mgr.restore_backup(account, "alice-latest.enc", dry_run=True)

# 3. 同裝置正式恢復
req, restore_result = request_mgr.execute_same_device_restore(
    account, recovery_mgr, "alice-latest.enc"
)
```

---

## 4. 備份格式與版本規則

### 外層 Envelope（UTF-8 Canonical JSON）

| 欄位 | 型別 | 說明 |
|---|---|---|
| `format_version` | `int` | 目前固定為 `1`（嚴格檢查 `type(v) is int`，拒絕未知版本與 `bool`） |
| `algorithm` | `str` | 目前固定為 `"AES-256-GCM"` |
| `backup_id` | `str (UUID)` | 本次備份識別碼 |
| `owner_id` | `str (UUID)` | 備份擁有者帳號 ID |
| `created_at` | `str (ISO-8601 UTC)` | 含時區且正規化為 `...Z` |
| `key_id` | `str` | 用於向 `BackupKeyProvider` 取得 256-bit 備份金鑰的識別碼 |
| `nonce` | `str (Base64)` | 12-byte 隨機 AES-GCM nonce |
| `ciphertext` | `str (Base64)` | AES-256-GCM 密文與完整 16-byte authentication tag |

- **AAD（Additional Authenticated Data）**：
  `b"InfoSec-ChatRoom/P4/BackupHeader/v1\n"` + canonical JSON（`sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False`）編碼後的所有 6 個 header 欄位。
- 在 AEAD 解密與 tag 驗證通過前，外層所有 metadata 一律視為不可信。

### 內層加密 Payload（UTF-8 JSON，僅於記憶體解密）

包含 `format_version`、`backup_id`、`owner_id`、`created_at`、`message_count` 與 `messages`。
解密後會再次交叉比對 `format_version`、`backup_id`、`owner_id`、`created_at` 是否與外層 header 一致，並逐筆驗證每則訊息屬於目前 `AccountContext.account_id`。

### 上限預設值（`BackupConfig`）

- `max_backup_bytes`：預設 `10 * 1024 * 1024`（10 MiB）
- `max_messages`：預設 `100_000` 筆

---

## 5. 金鑰來源、保管責任與已知限制

### 金鑰來源與保管責任

- `BackupKeyProvider` 由外部注入 256-bit（32 bytes）的**備份專用金鑰**。
- 嚴禁重用聊天室即時通訊的 Session Key 作為備份金鑰。
- 預設 `UnconfiguredBackupKeyProvider` 在未接上正式提供者時會直接拋出 `BackupKeyError`，絕不默默生成新金鑰假裝可解密舊備份。
- `InMemoryDemoKeyProvider` 僅供測試與 CLI demo 使用：金鑰只存在於行程記憶體中，**不具備跨程序永久恢復能力**，亦不是正式安全金鑰儲存系統。
- 備份檔案、SQLite 資料庫、日誌與例外訊息均不得包含任何金鑰明文。

### 重要安全聲明與已知限制

- **恢復了聊天密文，不代表已恢復解密它所需的歷史金鑰。**（聊天訊息本身的 `ciphertext` 仍須依賴 P3 的金鑰管理能力才能解密閱讀。）
- **第一版備份不包含私鑰或 Session Key。**（亦不恢復即時通訊重放保護視窗或發送序號，且不會將恢復的歷史訊息透過 WebSocket 重發。）
- **金鑰遺失後的恢復尚未完成。**（跨裝置或金鑰遺失需待 P3 正式裝置授權與安全金鑰移轉完成整合。）
- **備份驗證成功不代表它一定是最新版本。**（AEAD 僅保證該份檔案由對應金鑰加密且未被竄改，無法單憑本地檔案對抗伺服器／儲存層的舊版回放攻擊。）
- **模擬同步測試通過不代表已完成正式後端同步。**（目前 P1 後端僅提供 `/messages?peer_id=<uuid>` 最近 100 筆查詢，尚無分頁或穩定同步游標。）
- **同裝置 demo 成功不代表已完成跨裝置安全恢復。**（跨裝置恢復預設保持在 `PENDING_AUTH` 且禁止授權與還原。）

---

## 6. 錯誤處理與恢復狀態

### 主要例外層級（`client/recovery/errors.py`）

- `RecoveryError`（基底例外）
  - `ValidationError` / `AccountScopeError`：UUID、時間格式、extensions 或帳號歸屬不合法。
  - `BackupFormatError`：無效 JSON／Base64、欄位增減、未知版本、截斷或 payload 結構異常（含 envelope header 或解密後 payload 外層的超長整數、過深巢狀、超出範圍的時間、不合法 `key_id` 等惡意輸入；解析時不會漏出 `ValueError`／`RecursionError`／`OverflowError`）。解密後 payload **內個別訊息**的欄位錯誤（例如訊息 `created_at` 超出範圍、`extensions` 巢狀過深、含孤立 surrogate 的字串）以 `ValidationError` 回報（訊息會標明 index）。
  - `BackupLimitError`：超過檔案大小或訊息筆數上限。
  - `BackupKeyError`：未設定 `BackupKeyProvider`、找不到 `key_id` 或金鑰長度非 32 bytes。
  - `BackupCryptoError`：GCM tag 驗證失敗（金鑰錯誤、header／nonce／密文／tag 任一遭竄改）。
  - `BackupStorageError`：路徑穿越、找不到備份檔或原子寫入失敗。
  - `MessageConflictError`：相同 `message_id` 但正規化內容不同（整批拒絕，附帶 `.conflicts` 明細）。
  - `RepositoryTransactionError`：寫入途中交易失敗並已完整 rollback。
  - `AuthorizationRequiredError` / `InvalidStateTransitionError`：跨裝置未經正式授權或非法狀態轉換。
  - `SyncError`：遠端分頁游標未推進或違反同步協定。

### 恢復請求狀態機（`RecoveryRequestStatus`）

- **Mode A（`SAME_DEVICE`）**：裝置仍持有金鑰時，執行 `RESTORING -> COMPLETED`（失敗則轉為 `FAILED`）。
- **Mode B（`CROSS_DEVICE`）**：建立時為 `PENDING_AUTH`，合法轉換為：
  - `PENDING_AUTH -> AUTHORIZED | CANCELLED | FAILED`（僅在注入的 `RecoveryAuthorizer` 回傳 `authorized=True` 且具備有效 `authorization_ref` 時才允許進入 `AUTHORIZED`）
  - `AUTHORIZED -> RESTORING | CANCELLED | FAILED`
  - `RESTORING -> COMPLETED | FAILED`
  - `COMPLETED`、`FAILED`、`CANCELLED` 為終止狀態，不可再轉換。

---

## 7. P1、P2、P3、P4 介面交接表

| 角色 | 負責內容 | 與 P4 介接點 / 預期提供規格 | 目前狀態 |
|---|---|---|---|
| **P1（Backend & DB）** | 完整歷史分頁、穩定同步游標、雲端備份儲存 API | 提供可實作 `RemoteMessageSource`（含穩定 `cursor` 與完整歷史語意）的後端 API；未來新增 `backups` 與恢復相關 API | Phase 1 僅有 `GET /messages?peer_id=<uuid>` 最近 100 筆，尚未提供分頁 |
| **P2（Client App）** | 正式 `MessageRepository` adapter、UI、目前帳號 context | 實作 `MessageRepository`（`snapshot_messages`、`get_messages_by_ids`、`import_messages_atomic`、`get_sync_checkpoint`），提供 `AccountContext` 並串接 `BackupManager` / `RecoveryManager` / `SyncManager` | 尚未提供正式 UI 與本地 DB |
| **P3（Crypto & Device）** | 安全 `BackupKeyProvider`、金鑰生命週期、跨裝置授權、安全金鑰移轉、歷史訊息解密金鑰 | 實作 `BackupKeyProvider`（256-bit 備份專用金鑰）與 `RecoveryAuthorizer`（正式裝置授權與安全金鑰移轉後回傳含 `authorization_ref` 之決定） | 已有底層密碼學模組於 `origin/Cryptography`，尚未整合進 `main` |
| **P4（Secure Recovery）** | 備份格式、備份／恢復流程、原子寫入與交易回滾、去重與衝突偵測、同步協調與測試 | 提供 `client/recovery/` 協定、管理器、參考 SQLite/檔案/AES-GCM adapter、CLI demo 與測試 | **已完成獨立核心 MVP** |
