from fastapi import APIRouter, HTTPException

from app.database import database

router = APIRouter(tags=["health"])


@router.get("/health", summary="服務狀態")
def health():
    return {"status": "ok"}


@router.get(
    "/health/db",
    summary="資料庫連線狀態",
    responses={503: {"description": "資料庫無法連線"}},
)
def health_db():
    try:
        database.ping()
    except Exception:
        raise HTTPException(status_code=503, detail="database unavailable")
    return {"status": "ok", "database": "connected"}
