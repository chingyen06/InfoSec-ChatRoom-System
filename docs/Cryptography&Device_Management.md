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

**Phase 2 開發前準備事項 — Member 3**

目前 Phase 1 的密碼學基礎模組已初步建立，包含 X25519、HKDF-SHA256、AES-256-GCM、Ed25519、Key Serialization、Fingerprint 及 Replay Protection。

為了後續進行 E2EE 整合，希望各組員先完成以下項目：

**Member 1（Backend & Database）**
- 建立 Device 資料表及裝置註冊、公鑰查詢 API。
- 建立能夠儲存加密訊息的資料結構。
- WebSocket 支援結構化 JSON Payload。
- 整理目前的 API 與 Database Schema 文件。
- Server 不應取得明文訊息、私鑰或 Session Key。

**Member 2（Client & Messaging）**
- 將 UI、Messaging Service 與 WebSocket 通訊邏輯分離。
- 建立 Device Initialization 流程。
- 預留訊息加密及解密的呼叫介面。
- 建立本地訊息儲存與安全異常處理框架。
- 不需要自行實作密碼學演算法。

**Member 4（Secure Recovery）**
- 區分資料毀損與裝置／金鑰遺失兩種情境。
- 優先建立 Backup Manager、Recovery Request Manager。
- 建立資料回復生命週期及歷史訊息去重機制。
- 預留 Recovery Authorization 與 Secure Key Transfer 介面。
- 正式的備份加密、裝置授權及金鑰移轉將與 Member 3 共同開發。

**Phase 3 開發前準備事項 — Member 3**

目前 Phase 2 的 Secure Messaging Protocol 已初步完成，包含 Authenticated Key Exchange、Directional Session Keys、Mutual Key Confirmation、Replay Protection、Session Lifecycle Management 及 Messaging Adapter。

為了後續進行 Device Identity & Trust Management，希望各組員先完成以下項目：

**Member 1（Backend & Database）**
- 修正 Sender Echo 與同帳號不同裝置的訊息轉送機制。
- 完善 WebSocket 斷線、裝置離線及錯誤回應處理。
- 確認 Session-based Message Storage 與冪等重送機制。
- 更新相關 API 文件及整合測試。

**Member 2（Client & Messaging）**
- 完成 REST API 與 WebSocket Transport。
- 串接 `MessagingAdapter`，完成金鑰協商及訊息加解密流程。
- 完善 Device Initialization 與 Session Lifecycle 管理。
- 更新本地資料庫，支援 Session ID 與完整加密封包。
- 完成 Outbox、訊息重送、Sender Echo 比對及安全異常處理。
- 完成 Client 與 Backend 的實際通訊測試。

**Member 4（Secure Recovery）**
- 確保 Backup、Recovery、Sync 支援 Version 2 加密封包。
- 完整保留加密封包的安全關鍵欄位。
- 完善歷史訊息去重及安全欄位衝突偵測機制。
- 與 Member 2 確認本地資料庫及 MessageRepository 整合介面。
- 維持未經授權的跨裝置恢復拒絕機制。
- 正式裝置授權、安全金鑰儲存及金鑰移轉將於後續階段與 Member 3 共同開發。
