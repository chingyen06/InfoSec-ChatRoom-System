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

需要 Python 3.12+，從專案根目錄執行。目前僅有啟動骨架，尚未接上聊天介面。

```powershell
python -m client --check-config              # 檢查設定
python -m client                             # 建立或升級本地 SQLite 資料庫
python -m client --help                      # 查看設定參數
python -m unittest discover -s tests/client -v # 執行客戶端測試
```

## 目錄

| 路徑 | 說明 |
|---|---|
| `client/ui/`、`client/application/` | 畫面與應用流程，目前為骨架 |
| `client/domain/` | 帳號範圍與訊息信封模型 |
| `client/transport/` | 通訊介面，目前為骨架 |
| `client/storage/` | 本地 SQLite schema、版本升級與訊息儲存 |
| `client/integrations/` | 其他成員模組的 adapters，目前為骨架 |
| `client/config.py`、`client/logging_config.py` | 客戶端獨立設定與安全事件日誌 |
| `tests/client/` | 客戶端設定、啟動、日誌與資料庫測試 |
| `server/app/api/` | REST 與 WebSocket 路由 |
| `server/app/models.py` | 資料表定義 |
| `server/app/schemas.py` | 請求與回應格式 |
| `server/app/auth.py`、`security.py` | 註冊登入、密碼雜湊、JWT |
| `server/app/devices.py` | 裝置註冊、公鑰查詢、撤銷 |
| `server/app/messages.py`、`connections.py` | 訊息儲存與連線管理 |
| `tests/server/` | Server 整合測試 |
| `docs/API.md`、`docs/DATABASE.md` | API 規格與資料庫結構 |
