import asyncio
import base64
import json
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials
from starlette.concurrency import run_in_threadpool

from app.auth import authenticate_token, bearer_scheme
from app.config import settings
from app.connections import manager
from app.database import database
from app.rate_limit import RateLimiter
from app.recovery_grants import MAX_SNAPSHOT_BYTES, MAX_WIRE_BYTES, Delivery
from app.recovery_store import ClosedTransfer
from app.recovery_transfers import DeviceCaller, RecoveryNotifier, RecoveryPolicy, RecoveryTransferService
from app.schemas import RecoveryDelivery, RecoveryReceipt
from app.validation import decode_base64, parse_uuid_v4, strict_json_loads

router = APIRouter(tags=["recovery"])

FIELD_LIMITS = {"grant": MAX_WIRE_BYTES, "packet": MAX_WIRE_BYTES, "snapshot": MAX_SNAPSHOT_BYTES}


def _base64_length(size: int) -> int:
    return 4 * ((size + 2) // 3)


MAX_BODY_BYTES = sum(map(_base64_length, FIELD_LIMITS.values())) + 1024

upload_limiter = RateLimiter(settings.recovery_uploads_per_minute)
request_limiter = RateLimiter(settings.recovery_requests_per_minute)
notifier = RecoveryNotifier(manager)

COMMON_RESPONSES = {
    401: {"description": "token 無效"},
    403: {"description": "沒有已認證的裝置連線，或裝置、帳號與授權不符"},
    410: {"description": "授權已過期、取消或撤銷"},
    422: {"description": "格式、簽章、摘要或封裝 metadata 不符"},
    429: {"description": "超過請求頻率或帳號容量"},
}


async def get_caller(credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)) -> DeviceCaller:
    """裝置身分取自以同一 token 完成 Challenge-Response 的現存連線，不接受 Client 自行宣告。"""
    claims = await run_in_threadpool(authenticate_token, credentials.credentials)
    if claims is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")
    device_id = manager.authenticated_device(claims.user_id, credentials.credentials)
    if device_id is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "authenticated device connection required")
    return DeviceCaller(claims.user_id, device_id)


def parse_grant_id(grant_id: str) -> uuid.UUID:
    try:
        return parse_uuid_v4(grant_id)
    except ValueError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "grant_id must be a canonical UUIDv4") from None


def _enforce(limiter: RateLimiter, caller: DeviceCaller) -> None:
    retry_after = limiter.acquire(caller.user_id)
    if retry_after is not None:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS, "too many recovery requests", headers={"Retry-After": str(retry_after)}
        )


def _too_large() -> HTTPException:
    return HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "recovery delivery too large")


async def _read_body(request: Request) -> bytes:
    """邊讀邊檢查大小，超過上限立即中止，不等待整個請求。"""
    declared = request.headers.get("content-length", "")
    if declared.isdecimal() and int(declared) > MAX_BODY_BYTES:
        raise _too_large()
    body = bytearray()
    try:
        async with asyncio.timeout(settings.recovery_upload_timeout_seconds):
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_BODY_BYTES:
                    raise _too_large()
                body += chunk
    except TimeoutError:
        raise HTTPException(status.HTTP_408_REQUEST_TIMEOUT, "upload timed out") from None
    return bytes(body)


def _parse_delivery(body: bytes) -> Delivery:
    invalid = HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "invalid recovery delivery")
    try:
        data = strict_json_loads(body.decode("utf-8"), max_chars=MAX_BODY_BYTES)
    except (ValueError, RecursionError):
        raise invalid from None
    if type(data) is not dict or set(data) != set(FIELD_LIMITS):
        raise invalid
    fields = {}
    for name, limit in FIELD_LIMITS.items():
        value = data[name]
        if type(value) is not str or not value:
            raise invalid
        if len(value) > _base64_length(limit):
            raise _too_large()
        try:
            fields[name] = decode_base64(value, name)
        except ValueError:
            raise invalid from None
        if len(fields[name]) > limit:
            raise _too_large()
    return Delivery(**fields)


def _encode_delivery(delivery: Delivery) -> bytes:
    fields = {name: base64.b64encode(getattr(delivery, name)).decode("ascii") for name in FIELD_LIMITS}
    return json.dumps(fields, separators=(",", ":")).encode("ascii")


def _upload(caller: DeviceCaller, grant_id: uuid.UUID, body: bytes) -> str:
    delivery = _parse_delivery(body)
    with database.session_factory() as session:
        return _service(session).upload(caller, grant_id, delivery)


def _download(caller: DeviceCaller, grant_id: uuid.UUID) -> bytes:
    with database.session_factory() as session:
        delivery = _service(session).download(caller, grant_id)
    return _encode_delivery(delivery)


def _cancel(caller: DeviceCaller, grant_id: uuid.UUID) -> list[ClosedTransfer]:
    with database.session_factory() as session:
        return _service(session).cancel(caller, grant_id)


def _service(session) -> RecoveryTransferService:
    return RecoveryTransferService(session, RecoveryPolicy.from_settings(settings))


@router.post(
    "/recovery/transfers/{grant_id}",
    response_model=RecoveryReceipt,
    summary="來源裝置上傳加密備份與金鑰封裝",
    responses={
        **COMMON_RESPONSES,
        408: {"description": "上傳逾時"},
        409: {"description": "相同 grant ID 已用於不同內容"},
        413: {"description": "超過大小上限"},
    },
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": RecoveryDelivery.model_json_schema()}},
        }
    },
)
async def upload_transfer(
    request: Request,
    grant_id: uuid.UUID = Depends(parse_grant_id),
    caller: DeviceCaller = Depends(get_caller),
):
    _enforce(upload_limiter, caller)
    body = await _read_body(request)
    return RecoveryReceipt(ref=await run_in_threadpool(_upload, caller, grant_id, body))


@router.get(
    "/recovery/transfers/{grant_id}",
    response_model=RecoveryDelivery,
    summary="目標裝置下載加密備份與金鑰封裝",
    responses={**COMMON_RESPONSES, 404: {"description": "尚未上傳"}},
)
async def download_transfer(
    grant_id: uuid.UUID = Depends(parse_grant_id),
    caller: DeviceCaller = Depends(get_caller),
):
    _enforce(request_limiter, caller)
    content = await run_in_threadpool(_download, caller, grant_id)
    return Response(content, media_type="application/json", headers={"Cache-Control": "no-store"})


@router.delete(
    "/recovery/transfers/{grant_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="來源或目標裝置取消授權",
    responses={code: COMMON_RESPONSES[code] for code in (401, 403, 429)},
)
async def cancel_transfer(
    grant_id: uuid.UUID = Depends(parse_grant_id),
    caller: DeviceCaller = Depends(get_caller),
) -> None:
    _enforce(request_limiter, caller)
    await notifier.notify(await run_in_threadpool(_cancel, caller, grant_id))
