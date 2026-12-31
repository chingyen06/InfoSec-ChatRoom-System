import asyncio
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from starlette.concurrency import run_in_threadpool

from app.auth import AuthService, get_auth_service, get_current_claims, get_current_user
from app.connections import manager
from app.devices import DeviceService, get_device_service
from app.models import User
from app.recovery_transfers import RecoveryNotifier
from app.schemas import DeviceOut, DevicePublicOut, DeviceRegister
from app.security import TokenClaims

router = APIRouter(tags=["devices"])


@router.post(
    "/devices",
    response_model=DeviceOut,
    status_code=status.HTTP_201_CREATED,
    summary="註冊目前使用者的裝置與公鑰",
    responses={409: {"description": "裝置公鑰已註冊"}},
)
def register_device(
    body: DeviceRegister,
    user: User = Depends(get_current_user),
    service: DeviceService = Depends(get_device_service),
):
    return service.register(user, body)


@router.get("/devices", response_model=list[DeviceOut], summary="目前使用者的所有裝置（含已撤銷）")
def list_devices(
    user: User = Depends(get_current_user),
    service: DeviceService = Depends(get_device_service),
):
    return service.list_for_user(user.id)


@router.get(
    "/users/{username}/devices",
    response_model=list[DevicePublicOut],
    summary="指定使用者的有效裝置與公鑰",
    responses={404: {"description": "查無使用者"}},
)
def list_user_devices(
    username: str,
    _: User = Depends(get_current_user),
    auth: AuthService = Depends(get_auth_service),
    service: DeviceService = Depends(get_device_service),
):
    target = auth.find_by_username(username)
    if not target:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "user not found")
    return service.list_for_user(target.id, active_only=True)


@router.get(
    "/devices/{device_id}",
    response_model=DevicePublicOut,
    summary="查詢單一裝置公鑰",
    responses={404: {"description": "查無裝置"}},
)
def get_device(
    device_id: uuid.UUID,
    _: User = Depends(get_current_user),
    service: DeviceService = Depends(get_device_service),
):
    device = service.get(device_id)
    if not device:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "device not found")
    return device


@router.delete(
    "/devices/{device_id}",
    response_model=DeviceOut,
    summary="撤銷自己的裝置",
    responses={403: {"description": "非本人裝置"}, 404: {"description": "查無裝置"}},
)
async def revoke_device(
    device_id: uuid.UUID,
    user: User = Depends(get_current_user),
    claims: TokenClaims = Depends(get_current_claims),
    service: DeviceService = Depends(get_device_service),
):
    result = await run_in_threadpool(service.revoke, user, device_id, claims.session_id)
    await RecoveryNotifier(manager).notify(result.closed_transfers)
    # 先標記 4403 的裝置連線，其餘以同一登入開啟的連線以 4401 關閉
    await asyncio.gather(manager.close_device(result.device.id), manager.close_logins(result.ended_logins))
    return result.device
