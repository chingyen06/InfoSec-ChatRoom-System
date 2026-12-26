# Cryptography & Device Management - Phase 1 Review

本文件依 Phase 1-1～1-6 的開發討論整理，未直接檢查目前 GitHub 原始碼或執行容器測試。函式介面以先前提供的程式及整合範例為準；合併前須核對實際實作。所有協定格式與參數均為原型提案，並非已定案的團隊規格。

## Development Status
建立可獨立測試的 Client-side Cryptography 與 Replay Protection 元件，不依賴 Server API 或前端 UI。

| Phase | 目的 | 檔案 |
|-------|------|-------|
|1-1|X25519、Ed25519 金鑰生成|key_manager.py|
|1-2|X25519 金鑰交換、HKDF-SHA256|key_exchange.py, key_derivation.py|
|1-3|AES-256-GCM 加解密、完整性驗證|encryption.py|
|1-4|Ed25519 數位簽章與驗證|signature.py
|1-5|金鑰序列化、Base64、SHA-256 指紋|key_manager.py, serialization.py, fingerprint.py|
|1-6|Sequence Number、Bitmap Sliding Window|replay_protection.py|

**註 : Phase 2 仍須完成經身分驗證的金鑰協商、正式封包格式及 Session 管理。**

## Module Architecture

```
client/
├── Dockerfile
├── requirements.txt
├── __init__.py
├── crypto/
│   ├── __init__.py
│   ├── key_manager.py
│   ├── key_exchange.py
│   ├── key_derivation.py
│   ├── encryption.py
│   ├── signature.py
│   ├── serialization.py
│   └── fingerprint.py
├── device/
│   └── __init__.py
└── security/
    ├── __init__.py
    └── replay_protection.py
tests/ (repository root)
├── crypto/
└── security/
    ├── test_replay_protection.py
    └── test_replay_integration.py
```

**crypto/ 負責底層運算；`security/` 負責有狀態的安全控制。Server 不應呼叫 Client 私鑰運算或持有明文金鑰。**

## Cryptography API Reference

### Key Manager — client.crypto.key_manager
| Function | Input | Output |
|---|---|---|
| `generate_x25519_keypair()` | 無 | `(private_key, public_key)` X25519 objects |
| `generate_ed25519_keypair()` | 無 | `(private_key, public_key)` Ed25519 objects |
| `serialize_public_key(public_key)` | Public key object | 32-byte raw key |
| `serialize_private_key(private_key)` | Private key object | 32-byte raw key（未加密） |
| `deserialize_x25519_public_key(key_bytes)` | 32 bytes | X25519PublicKey |
| `deserialize_x25519_private_key(key_bytes)` | 32 bytes | X25519PrivateKey |
| `deserialize_ed25519_public_key(key_bytes)` | 32 bytes | Ed25519PublicKey |
| `deserialize_ed25519_private_key(key_bytes)` | 32 bytes | Ed25519PrivateKey |

### Key Exchange & Derivation
| Function | Input | Output |
|---|---|---|
| `exchange_shared_secret(private_key, peer_public_key)` | X25519 private/public objects | 32-byte shared secret |
| `derive_session_key(shared_secret, salt, info=...)` | 32-byte secret、32-byte salt、bytes info | 32-byte session key |

原型預設 info：`b"InfoSec-ChatRoom/v1/session-key"`。HKDF salt 不需保密，但雙方須一致且協商內容須經驗證。不可直接使用 shared secret 作 AES key。錯誤金鑰型別、無效交換或不符長度的輸入必須拒絕。Phase 2 須使用經驗證的 handshake transcript、雙方身分、方向及用途區分衍生金鑰；不得直接將原型靜態 DH 視為具有 forward secrecy 的協定。

### Encryption — client.crypto.encryption
| Parameter | Type / meaning |
|---|---|
| session_key | bytes，32 bytes |
| plaintext | bytes |
| aad | bytes，不加密但受到完整性保護 |
| nonce | bytes，12 bytes |
| ciphertext | bytes，包含 16-byte GCM authentication tag |

解密驗證失敗應拒絕封包（cryptography.exceptions.InvalidTag），不得交付明文。相同 key 下 nonce 不得重複；原型使用隨機 nonce，仍須限制每把金鑰使用量並輪替。Sequence Number 目前不是 nonce。

### Digital Signature — client.crypto.signature

sign_message 回傳 64-byte signature；`verify_signature` 依整合範例回傳 bool。簽章資料須包含經確定性編碼的 metadata、nonce、ciphertext（含 tag），並具備協定及用途標籤。驗證必須使用獨立確認可信的 public key；簽章不提供保密性。

### Serialization & Fingerprint
| Module | Function | Output |
|---|---|---|
| serialization | `encode_base64(data: bytes)` | str |
| serialization | `decode_base64(encoded_data: str)` | bytes |
| fingerprint | `generate_fingerprint(public_key)` | 64-character lowercase hex |
| fingerprint | `verify_fingerprint(public_key, expected_fingerprint)` | bool |

其中 algorithm 為 b"X25519" 或 b"Ed25519"。此格式須共同確認；可信指紋不能僅從提供公鑰的同一個不可信 Server 取得。指紋不等於裝置授權。

### Replay Protection — client.security.replay_protection
| Interface | 行為 |
|---|---|
| `SequenceGenerator()` | 單一發送方向計數器 |
| `next_sequence()` | 由 1 遞增，耗盡時 OverflowError |
| `ReplayProtection(window_size=64)` | 單一接收方向視窗 |
| `highest_sequence` | 目前最高已接受編號 |
| `can_accept(sequence_number)` | 預檢查，不修改狀態 |
| `accept(sequence_number)` | 原子檢查與更新，回傳 bool |

Sequence Number 範圍 1～2^64−1；Window Size 原型 64（允許 1～4096）。支援視窗內亂序，拒絕重複與過舊編號。`threading.Lock` 只保護單一程序中的同一實例，不提供跨程序持久化。
呼叫規則： 先 can_accept，再驗證可信身分、簽章、GCM tag，最後 accept 成功才交付明文。不可在驗證前更新視窗。每個 session、sender device、recipient device、key epoch 及方向須獨立管理。

## Cryptographic Specifications
| Data | Raw length | Standard Base64 length |
|---|---:|---:|
| X25519 public key | 32 B | 44 chars |
| Ed25519 public key | 32 B | 44 chars |
| HKDF salt | 32 B | 44 chars |
| AES-GCM nonce | 12 B | 16 chars |
| Ed25519 signature | 64 B | 88 chars |
| GCM tag | 16 B | 24 chars（若獨立編碼） |
| Ciphertext with tag | plaintext bytes + 16 | 4 × ceil((plaintext bytes + 16)/3) |
| Fingerprint | 32-byte digest | 64 hex chars（原型不採 Base64） |

# 最後收尾確認
Member 1 — Server & Database
- [ ] 確認 Secure Message v2 的 REST API、WebSocket 路由及資料庫欄位整合。
- [ ] 驗證裝置認證、裝置撤銷及未授權連線拒絕機制。
- [ ] 驗證 Recovery Relay 的存取權限、授權期限、取消及重複請求處理。
- [ ] 確認 Server、Database 及 Log 不保存正式 E2EE 訊息明文或私密金鑰。
- [ ] 與 Member 2 確認是否停用舊版 v1 明文通訊模式。
- [ ] 執行完整 Backend 與 Database 測試。
Member 2 — Client Application
- [ ] 確認正式 Application 使用 Member 3 提供的 Cryptography、Device 及 Backup Provider。
- [ ] 驗證裝置註冊、雙指紋確認、Key Exchange、加密通訊及重新連線流程。
- [ ] 確認未信任、已撤銷或未完成認證的裝置無法進行安全通訊。
- [ ] 驗證 Backup、Archive Key 管理及歷史訊息顯示功能。
- [ ] Review 最新新增的跨裝置復原 UI 與 Application 整合。
- [ ] 驗證跨裝置復原、使用者核准、預覽、還原及取消操作。
- [ ] 確認 tests/device/desktop_live.py 實際執行通過。
- [ ] 執行完整 Client 與 Backend 整合測試。
Member 4 — Secure Data Recovery
- [ ] 確認正式 Backup Key Provider 與 v2 Backup Envelope 相容。
- [ ] 驗證同裝置資料復原及跨裝置資料復原流程。
- [ ] 確認 Recovery Grant 的一次性授權、有效期限及範圍限制。
- [ ] 驗證資料去重、交易原子性、衝突處理及失敗 Rollback。
- [ ] 確認 Archive 歷史訊息的 30 天保存政策及授權範圍。
- [ ] 確認復原過程不還原舊 Session Key、Replay State 或 Outbox。
- [ ] 與 Member 1 確認雲端備份及完整歷史同步是否納入最終交付範圍。
- [ ] 執行完整 Recovery 與 Compatibility 測試。
全組共同收尾事項
- [ ] 確認各自負責模組的測試全部通過，提供測試結果。
- [ ] Review Cryptography 分支的最終 Pull Request。
- [ ] 統一 API、Database、Client、Cryptography 與 Recovery 說明文件。
- [ ] 完成合併至 main 後的全系統整合測試。
- [ ] 確認沒有未解決的重大安全漏洞。
