# InfoSec ChatRoom System

端對端加密聊天室，後端為 FastAPI + PostgreSQL，以 Docker Compose 執行。

## 啟動

1. 複製環境設定並修改密碼與 `JWT_SECRET`：

   ```powershell
   Copy-Item .env.example .env
   ```

2. 啟動服務：

   ```powershell
   docker compose up -d --build
   ```

3. 確認狀態：`http://localhost:${SERVER_PORT}/health/db`（預設 8000，可在 `.env` 修改 `SERVER_PORT`）。

互動式 API 文件：`/docs`。完整規格見 [docs/API.md](docs/API.md)。

## 常用指令

```powershell
docker compose logs -f server
docker compose down
docker compose down -v
```

`down -v` 會一併刪除資料庫資料。資料表結構變更後須執行 `docker compose down -v` 重建，見 [docs/DATABASE.md](docs/DATABASE.md)。

## 測試

```powershell
docker compose run --rm --no-deps server sh -c "pip install -q -r tests/server/requirements.txt && python -m pytest tests/server -q"
```

測試會寫入目前 `.env` 指定的資料庫，建議使用獨立的 compose project 名稱（`docker compose -p chattest ...`）。

## 客戶端

Member 2 統一使用 Docker 內的 Python、Tk 與 WebSocket 依賴，本機只需 Docker 與瀏覽器。從專案根目錄執行：

```powershell
docker compose -f docker-compose.yml -f compose.member2.yml build client-test
docker compose -f docker-compose.yml -f compose.member2.yml run --rm --no-deps client-test
docker compose -f docker-compose.yml -f compose.member2.yml up -d client-demo
docker compose -f docker-compose.yml -f compose.member2.yml up -d client-ui
docker compose -f docker-compose.yml -f compose.member2.yml stop client-ui client-demo
```

真實雙端整合驗收（獨立暫存資料庫，預設使用 `main` 的後端）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File client/container/verify-backend.ps1


離線展示：`http://localhost:6081/vnc.html?autoconnect=true&resize=scale`（`alice / demo1234`，資料僅暫存）。
實際後端介面：`http://localhost:6080/vnc.html?autoconnect=true&resize=scale`，資料保存在 `member2-data` volume，停止服務仍保留。連接埠可用 `M2_DEMO_PORT`／`M2_UI_PORT` 調整。正式身分／信任提供者尚未設定，預設介面維持聊天未就緒。

## 目錄

| 路徑 | 說明 |
|---|---|
| `client/ui/`、`client/application/` | 登入、裝置初始化、聊天與本地歷史流程 |
| `client/Dockerfile.member2`、`compose.member2.yml`、`client/container/` | Member 2 共同執行環境、瀏覽器桌面與必要驗收 |
| `compose.member2.integration.yml` | 獨立後端與暫存 PostgreSQL 整合驗收環境 |
| `client/domain/` | 帳號範圍與訊息信封模型 |
| `client/transport/` | REST 與 WebSocket 通訊 |
| `client/storage/` | 本地 SQLite schema、版本升級與訊息儲存 |
| `client/integrations/` | MessagingAdapter 與其他成員介面適配 |
| `client/config.py`、`client/logging_config.py` | 客戶端獨立設定與安全事件日誌 |
| `tests/client/` | 客戶端單元、隔離整合與 Tk 驗收 |
| `tests/member2_backend/` | 真實後端雙端 P2 應用驗收 |
| `server/app/api/` | REST 與 WebSocket 路由 |
| `server/app/models.py` | 資料表定義 |
| `server/app/schemas.py` | 請求與回應格式 |
| `server/app/auth.py`、`security.py` | 註冊登入、密碼雜湊、JWT |
| `server/app/devices.py` | 裝置註冊、公鑰查詢、撤銷 |
| `server/app/messages.py`、`connections.py` | 訊息儲存與連線管理 |
| `tests/server/` | Server 整合測試 |
| `docs/API.md`、`docs/DATABASE.md` | API 規格與資料庫結構 |
