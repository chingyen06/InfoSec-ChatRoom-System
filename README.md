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

`down -v` 會一併刪除資料庫資料。

## 目錄

| 路徑 | 說明 |
|---|---|
| `server/app/api/` | REST 與 WebSocket 路由 |
| `server/app/models.py` | 資料表定義 |
| `server/app/schemas.py` | 請求與回應格式 |
| `server/app/auth.py`、`security.py` | 註冊登入、密碼雜湊、JWT |
| `server/app/messages.py`、`connections.py` | 訊息儲存與連線管理 |
| `docs/API.md` | API 規格 |
