import asyncio
import uuid

from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.websockets import WebSocket

from app.config import settings
from app.connections import manager
from app.database import database
from app.device_auth import AuthError, ChallengeService, utc_now
from app.devices import DeviceService
from app.frames import error_frame, ws_frame
from app.schemas import AuthProofFrame
from app.security import TokenClaims
from app.sessions import LoginSessionService
from app.validation import strict_json_loads

# 逾時：Challenge 有效期限之外多給 Client 的網路與簽章時間，超過仍未回應就中斷連線。
RESPONSE_GRACE_SECONDS = 5.0

# 供測試調整時間來源；正式環境一律使用系統 UTC 時間。
clock = utc_now


def _challenge_service(session) -> ChallengeService:
    return ChallengeService(
        session,
        server_id=settings.server_id,
        ttl_seconds=settings.device_challenge_ttl_seconds,
        clock=clock,
    )


def _issue(user_id: uuid.UUID, device_id: uuid.UUID, connection_id: uuid.UUID) -> dict:
    with database.session_factory() as session:
        return _challenge_service(session).issue(user_id, device_id, connection_id).to_frame_data()


def _verify(claims: TokenClaims, device_id: uuid.UUID, connection_id: uuid.UUID, proof: AuthProofFrame) -> None:
    with database.session_factory() as session:
        device = _challenge_service(session).verify_proof(
            proof.data.challenge_id, claims.user_id, device_id, connection_id, proof.data.signature
        )
        if not LoginSessionService(session).bind_device(claims, device_id):
            raise AuthError("auth_failed", "authentication failed")
        DeviceService(session).touch(device)


def _parse_proof(raw_text: str) -> AuthProofFrame:
    try:
        raw = strict_json_loads(raw_text)
    except ValueError:
        raise AuthError("invalid_message", "invalid message") from None
    if not isinstance(raw, dict):
        raise AuthError("invalid_message", "invalid message")
    if raw.get("type") != "auth_proof":
        raise AuthError("auth_required", "device authentication required before any other frame")
    try:
        return AuthProofFrame.model_validate(raw)
    except ValidationError:
        raise AuthError("invalid_message", "invalid message") from None


class DeviceAuthenticator:
    """單一 WebSocket 連線的裝置 Challenge-Response；成功前連線只在 pending 狀態，收不到任何轉送資料。"""

    def __init__(self, websocket: WebSocket, claims: TokenClaims, device_id: uuid.UUID):
        self._websocket = websocket
        self._claims = claims
        self._user_id = claims.user_id
        self._device_id = device_id
        self._connection_id = uuid.uuid4()

    async def run(self) -> bool:
        """回傳 True 表示已通過認證；False 表示已送出錯誤並關閉連線。"""
        try:
            challenge = await run_in_threadpool(_issue, self._user_id, self._device_id, self._connection_id)
            await self._websocket.send_json(ws_frame("auth_challenge", challenge))
            proof = _parse_proof(await self._receive())
            await run_in_threadpool(_verify, self._claims, self._device_id, self._connection_id, proof)
        except AuthError as error:
            await self._reject(error)
            return False
        if not manager.authenticate(self._user_id, self._websocket):
            return False  # 認證期間裝置被撤銷，連線已由撤銷流程關閉
        await self._websocket.send_json(
            ws_frame("auth_ok", {"device_id": str(self._device_id), "connection_id": str(self._connection_id)})
        )
        return True

    async def _receive(self) -> str:
        timeout = settings.device_challenge_ttl_seconds + RESPONSE_GRACE_SECONDS
        try:
            return await asyncio.wait_for(self._websocket.receive_text(), timeout)
        except asyncio.TimeoutError:
            raise AuthError("challenge_expired", "authentication timed out") from None

    async def _reject(self, error: AuthError) -> None:
        try:
            await self._websocket.send_json(error_frame(error.code, error.detail))
            await self._websocket.close(code=error.close_code)
        except Exception:
            pass
