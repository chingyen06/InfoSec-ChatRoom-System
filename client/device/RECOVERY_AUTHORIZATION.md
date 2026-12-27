# Phase 4-4 跨裝置復原授權 v1

正式入口沿用 `UnconfiguredRecoveryAuthorizer`，預設拒絕跨裝置還原。這份契約供 4-5 審查與串接。
實作不傳送或安裝金鑰。舊的 v1 無範圍備份不接受跨裝置授權。

## 信任來源

- B2 是仍可解鎖原始快照的來源裝置，B3 是已獨立註冊的目標裝置。兩者的帳號及伺服器必須相同，裝置 ID、Ed25519 及 X25519 公鑰各自不同。
- 雙端各自完成 Phase 3 連線持有證明，並透過獨立管道核對兩種指紋，保存於各裝置自己的 TrustStore。只接受 TRUSTED 紀錄。
- 另從本機獨立設定取得 `RecoveryAuthority`，內含授權識別碼、帳號範圍、B2 裝置 ID 及兩種指紋。禁止從請求、Grant、REST 候選或伺服器通知自動建立復原權限。
- `SecureDeviceProvider.recovery_endpoint` 使用該次驗證成功的 Provider。呼叫端提供的 `current(context, connection_id, peer, authority)` 須確認登入、連線、復原權限及雙端撤銷狀態仍有效。驗證器另檢查當次解鎖、裝置與信任檔案世代。所有操作在工作執行緒執行。
- B3 的 Ed25519 簽章證明對應簽章私鑰的持有，並綁定獨立核對過的 X25519 指紋。X25519 私鑰的實際使用和移轉端點驗證留待 4-5。

## 授權流程

1. B3 透過 `RecoveryRequestManager.create_cross_device_request` 固定目標及備份檔名。每個請求使用新的 `RecoveryAuthorizer`。B2 取得同一份 `RecoveryRequest`，用 `SourceApproval` 驗證範圍、快照 AEAD、必要的歷史副本及金鑰，產生一次性挑戰。
2. B3 解析 `RecoveryTerms`，核對本機請求及雙端身分後，用 `prove` 簽署挑戰。回傳證明前，先在目標 SQLite 登記唯一的 request_id、grant_id 和挑戰摘要。
3. B2 必須向使用者呈現實際目標與指紋、備份檔名、ID、摘要、金鑰用途及 ID、期限。只有在明確核准同一組條件後才能呼叫 `SourceApproval.approve`。此方法複查備份摘要並驗證 B3 簽章，簽發一次 Grant。
4. B3 將唯一欄位 `grant` 的原始位元組交給 `authorize_request`。驗證器核對本機挑戰、兩個簽章、備份、獨立權限及已驗證的移轉，才將 pending 轉為 authorized。授權引用為整份 Grant 的 SHA-256 小寫十六進位摘要。
5. `execute_cross_device_restore` 只接受請求原有檔名。預覽保留 authorized，執行時再次核對同一份讀入記憶體的位元組、有效期、範圍、金鑰、裝置及撤銷狀態。SQLite 在同一交易匯入信封、處理副本、將 authorized 轉為 consumed 並做最後檢查。任何失敗均回滾該交易。實際還原失敗或取消會關閉授權，須另建請求。
6. 重啟後不恢復進行中的授權。唯一性紀錄保留，已使用的請求、挑戰和 Grant 不可重新登記。假設本機資料庫及時鐘可信，無法防止完整舊快照回滾或惡意修改本機時間。

## 編碼與簽章

沿用 `canonical_json_bytes` 和嚴格 Base64。每份輸入上限 16 KiB，拒絕重複鍵、額外欄位和非標準編碼。
識別碼採標準 UUID 字串，request_id 和 grant_id 使用 UUIDv4。時間採 Unix 秒，接受區間為 issued 含至 expires 不含，最長 300 秒。

| 物件 | 內容 |
| --- | --- |
| terms | 固定 domain、version、purpose、server_id、scope、request_id、grant_id、雙端裝置 ID 與兩種指紋、authority_id、backup_ref、backup_id、backup_digest、backup_key、排序且不重複的 archive_keys、兩種金鑰用途、32 位元組隨機 challenge、issued、expires |
| proof | terms 和 target_signature。B3 用 Ed25519 簽署 target-possession 用途前綴與標準編碼的 terms |
| grant | proof 的全部欄位和 source_signature。B2 用 Ed25519 簽署 source-grant 用途前綴與標準編碼的 proof |

精確用途前綴與欄位名稱見 `_recovery_wire.py`。使用獨立 domain，不接受聊天訊息或登入簽章替代。

## 4-5 接口與限制

`VerifiedTransfer.verify` 必須由本機受信任的移轉實作提供。核對受保護的暫存金鑰、來源與目標、用途、範圍、Grant 摘要、備份摘要，以及仍有效的來源核准和撤銷狀態。交易內的檢查不可執行網路或寫入其他資料庫。驗證依據過舊或無法取得時必須拒絕。

移轉專用 Provider 必須標記 `transfer_only=True`，僅允許核准的 B3 以 B2 原始快照範圍讀取指定金鑰。不得透過同裝置入口使用或建立新備份。含歷史副本時，必須另行處理原始裝置綁定與目標本機保存，維持最初 30 天期限。4-4 未提供這個移轉實作。

單一快照授權約束用戶端操作。若不同備份共用同一把金鑰，直接交付該金鑰可能讓持有人解讀其他快照。4-5 審查須處理此風險、來源取消如何及時送達，以及金鑰安裝與交易失敗時的隔離策略，才可開放正式換機。
