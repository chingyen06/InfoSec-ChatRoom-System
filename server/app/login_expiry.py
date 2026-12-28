import asyncio
import logging
from datetime import datetime, timezone

from starlette.concurrency import run_in_threadpool
from starlette.websockets import WebSocket

from app.connections import WS_UNAUTHORIZED, ConnectionManager
from app.database import database
from app.security import TokenClaims
from app.sessions import LoginSessionService

logger = logging.getLogger(__name__)


def _remaining_seconds(claims: TokenClaims) -> float | None:
    with database.session_factory() as session:
        expires_at = LoginSessionService(session).expires_at(claims)
    return None if expires_at is None else (expires_at - datetime.now(timezone.utc)).total_seconds()


class LoginExpiryWatcher:
    """登入到期時關閉連線；到期前延長過登入則繼續等到新的期限。"""

    RETRY_SECONDS = 5.0

    def __init__(self, manager: ConnectionManager, websocket: WebSocket, claims: TokenClaims):
        self._manager = manager
        self._websocket = websocket
        self._claims = claims

    async def run(self) -> None:
        while (delay := await self._next_check()) is not None:
            await asyncio.sleep(delay)
        self._manager.remove(self._claims.user_id, self._websocket)
        try:
            await self._websocket.close(code=WS_UNAUTHORIZED)
        except Exception:
            pass  # 連線已由另一端或撤銷流程關閉

    async def _next_check(self) -> float | None:
        try:
            remaining = await run_in_threadpool(_remaining_seconds, self._claims)
        except Exception as error:
            logger.error("login expiry check failed: %s", type(error).__name__)
            return self.RETRY_SECONDS
        return None if remaining is None else max(remaining, 0.0) + 0.05
