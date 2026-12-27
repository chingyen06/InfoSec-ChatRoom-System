# InfoSec ChatRoom System

端對端加密聊天室，後端為 FastAPI + PostgreSQL，以 Docker Compose 執行。

## 啟動

1. 複製環境設定，修改 `POSTGRES_PASSWORD`，並將產生的亂數填入 `JWT_SECRET`：

   ```powershell
   Copy-Item .env.example .env
   docker run --rm python:3.12-slim python -c "import secrets; print(secrets.token_hex(32))"
   ```

   `JWT_SECRET` 空白、少於 32 字元或仍為 `change_me` 範例值時，Server 拒絕啟動。

2. 啟動服務：

   ```powershell
   docker compose up -d --build
   ```

3. 確認狀態：`http://localhost:${SERVER_PORT}/health/db`（預設 8000，可在 `.env` 修改 `SERVER_PORT`）。

預設只接受本機連線，其他電腦無法以 HTTP 連入。

互動式 API 文件：`/docs`。完整規格見 [docs/API.md](docs/API.md)。

## 讓其他電腦連線（HTTPS）

密碼與 token 不可經由未加密的網路傳送，遠端連線一律使用 HTTPS。

1. 建立憑證，將 `192.168.1.20` 換成 Server 的 IP（可用 Git Bash 執行）：

   ```bash
   mkdir -p certs
   MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=InfoSec-ChatRoom" -addext "subjectAltName=IP:192.168.1.20,DNS:localhost" -keyout certs/server.key -out certs/server.crt
   ```

2. 以 HTTPS 啟動，預設連接埠 8443（可用 `HTTPS_PORT` 調整）：

   ```powershell
   docker compose -f docker-compose.yml -f compose.https.yml up -d --build
   ```

3. 將 `certs/server.crt` 交給 Client 電腦，以環境變數 `SSL_CERT_FILE` 指定，伺服器網址填 `https://192.168.1.20:8443`。

`certs/server.key` 只能留在 Server，`certs/` 已排除於版本控制。HTTPS 模式只提供 HTTPS，不適用於以 `http://server:8000` 連線的 `compose.member2.yml`。

## 常用指令

```powershell
docker compose logs -f server
docker compose down
docker compose down -v
```

`down -v` 會一併刪除資料庫資料。Server 啟動時會自動升級資料表結構並保留既有資料，不需重建資料庫，見 [docs/DATABASE.md](docs/DATABASE.md)。

## 測試

```powershell
docker compose run --rm --no-deps server sh -c "pip install -q -r tests/server/requirements.txt && python -m pytest tests/server -q"
```

測試會寫入目前 `.env` 指定的資料庫，建議使用獨立的 compose project 名稱（`docker compose -p chattest ...`）。

## 客戶端

需 Docker Desktop（Linux containers）、PowerShell 與瀏覽器，從專案根目錄執行。以下單端環境先依前段準備 `.env`；自訂 `SERVER_ID` 時，另設相同的 `CHAT_CLIENT_SERVER_ID`。

```powershell
docker compose -f docker-compose.yml -f compose.member2.yml up -d --build client-ui
docker compose -f docker-compose.yml -f compose.member2.yml up -d --build client-demo
docker compose -f docker-compose.yml -f compose.member2.yml stop client-ui client-demo
```

離線展示：`http://localhost:6081/vnc.html?autoconnect=true&resize=scale`（`alice / demo1234`，資料僅暫存）。
單端正式 UI：`http://localhost:6080/vnc.html?autoconnect=true&resize=scale`，自行註冊，資料保存在 `member2-data` volume，停止服務仍保留。連接埠可用 `M2_DEMO_PORT`／`M2_UI_PORT` 調整。

中文／貼上：先點程式內的輸入欄，再點瀏覽器右下「中文輸入／貼上」→「輸入至程式」；訊息須按「送出訊息」，Enter 為換行。

複製／貼上：點選文字欄位後使用 `Ctrl+A`、`Ctrl+C`、`Ctrl+V`，並允許瀏覽器剪貼簿權限；可複製唯讀訊息及指紋，密碼欄不提供複製。單次上限 4000 字。

## 雙端互動桌面

完整操作步驟與故障排查見 [介面操作教學](docs/UI_GUIDE.md)。

獨立正式 Backend 與資料庫，不需 `.env`：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File client/container/desktop.ps1 -Action up
powershell -NoProfile -ExecutionPolicy Bypass -File client/container/desktop.ps1 -Action status
powershell -NoProfile -ExecutionPolicy Bypass -File client/container/desktop.ps1 -Action restart
powershell -NoProfile -ExecutionPolicy Bypass -File client/container/desktop.ps1 -Action stop
powershell -NoProfile -ExecutionPolicy Bypass -File client/container/desktop.ps1 -Action start
powershell -NoProfile -ExecutionPolicy Bypass -File client/container/desktop.ps1 -Action down
```

Alice：[6082](http://localhost:6082/vnc.html?autoconnect=true&resize=scale)；Bob：[6083](http://localhost:6083/vnc.html?autoconnect=true&resize=scale)。各自註冊，無預設帳密。
兩端登入、建立／解鎖金鑰並初始化，透過獨立管道核對兩個指紋後手動核准；重新連線，兩端按「準備接收」，再由一端「協商安全會話」。
「我的裝置」只供查看本機指紋；對方的「預期 X25519／Ed25519」請從選取對方裝置後，聊天區的「指紋／信任…」填寫。
`stop`／`down` 保留資料。以下指令會刪除這組桌面的全部資料：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File client/container/desktop.ps1 -Action reset -ConfirmReset
```

## 客戶端驗收

```powershell
# Client／Tk（先依前段準備 .env）
docker compose -f docker-compose.yml -f compose.member2.yml build client-test
docker compose -f docker-compose.yml -f compose.member2.yml run --rm --no-deps client-test

# 正式 Provider／Backend，使用獨立暫存資料庫
powershell -NoProfile -ExecutionPolicy Bypass -File client/container/verify-formal-backend.ps1

# 真實雙瀏覽器操作，使用獨立暫存環境
powershell -NoProfile -ExecutionPolicy Bypass -File client/container/verify-desktop.ps1

# 舊 Backend 相容性，僅使用指定分支的 server 快照
powershell -NoProfile -ExecutionPolicy Bypass -File client/container/verify-backend.ps1 -BackendRef main
powershell -NoProfile -ExecutionPolicy Bypass -File client/container/verify-backend.ps1 -BackendRef protocol-integration
```

## 目錄

| 路徑 | 說明 |
|---|---|
| `client/ui/`、`client/application/` | 登入、裝置初始化、聊天與本地歷史流程 |
| `client/Dockerfile.member2`、`compose.member2.yml`、`client/container/` | Member 2 共同執行環境、瀏覽器桌面與必要驗收 |
| `compose.member2.integration.yml` | 獨立後端與暫存 PostgreSQL 整合驗收環境 |
| `compose.member2.desktop.yml` | 保留獨立資料的雙端 noVNC 與正式 Backend |
| `compose.member2.formal-test.yml`、`compose.member2.desktop-test.yml` | 隔離正式 Provider／瀏覽器驗收 |
| `client/domain/` | 帳號範圍與訊息信封模型 |
| `client/transport/` | REST 與 WebSocket 通訊 |
| `client/storage/` | 本地 SQLite schema、版本升級與訊息儲存 |
| `client/integrations/` | MessagingAdapter 與其他成員介面適配 |
| `client/config.py`、`client/logging_config.py` | 客戶端獨立設定與安全事件日誌 |
| `tests/client/` | 客戶端單元、隔離整合與 Tk 驗收 |
| `tests/member2_backend/` | 真實後端雙端 P2 與正式 Provider 驗收 |
| `tests/member2_desktop/` | 真實 noVNC 雙端瀏覽器驗收 |
| `server/app/api/` | REST 與 WebSocket 路由 |
| `server/app/models.py` | 資料表定義 |
| `server/app/schemas.py` | 請求與回應格式 |
| `server/app/auth.py`、`server/app/security.py` | 註冊登入、密碼雜湊、JWT |
| `server/app/devices.py` | 裝置註冊、公鑰查詢、撤銷 |
| `server/app/messages.py`、`server/app/connections.py` | 訊息儲存與連線管理 |
| `tests/server/` | Server 整合測試 |
| `docs/API.md`、`docs/DATABASE.md` | API 規格與資料庫結構 |
