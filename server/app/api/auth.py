from collections.abc import Hashable

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.auth import AuthService, IssuedToken, get_auth_service, get_current_claims, get_current_user
from app.config import settings
from app.connections import manager
from app.models import User
from app.rate_limit import RateLimiter
from app.schemas import LoginRequest, RegisterRequest, TokenResponse, UserOut
from app.security import TokenClaims

router = APIRouter(tags=["auth"])

account_limiter = RateLimiter(settings.login_attempts_per_minute)
source_limiter = RateLimiter(settings.auth_requests_per_minute)


def _enforce(limiter: RateLimiter, key: Hashable) -> None:
    retry_after = limiter.acquire(key)
    if retry_after is not None:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS, "too many attempts", headers={"Retry-After": str(retry_after)}
        )


def _source(request: Request) -> str:
    return request.client.host if request.client else ""


async def limit_source(request: Request) -> None:
    _enforce(source_limiter, _source(request))


async def limit_login(request: Request, body: LoginRequest) -> None:
    """以來源加帳號計次，避免他人從別處故意鎖住帳號。"""
    _enforce(account_limiter, (_source(request), body.username))


def _token_response(token: IssuedToken) -> TokenResponse:
    return TokenResponse(access_token=token.access_token, expires_in=token.expires_in)


@router.post(
    "/register",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    summary="註冊",
    dependencies=[Depends(limit_source)],
    responses={409: {"description": "帳號已存在"}, 429: {"description": "嘗試次數過多"}},
)
def register(body: RegisterRequest, service: AuthService = Depends(get_auth_service)):
    return service.register(body.username, body.password)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="登入並取得 JWT",
    dependencies=[Depends(limit_source), Depends(limit_login)],
    responses={401: {"description": "帳號或密碼錯誤"}, 429: {"description": "嘗試次數過多"}},
)
def login(body: LoginRequest, service: AuthService = Depends(get_auth_service)):
    return _token_response(service.login(body.username, body.password))


async def get_connected_claims(claims: TokenClaims = Depends(get_current_claims)) -> TokenClaims:
    """裝置沒有連線時，僅持有 token 者不能延長登入。"""
    if manager.authenticated_device(claims.user_id, claims.session_id) is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "authenticated device connection required")
    return claims


@router.post(
    "/login/refresh",
    response_model=TokenResponse,
    summary="延長登入並取得新的 JWT",
    description="需有以此登入完成裝置認證的 WebSocket 連線。不超過 `LOGIN_MAX_MINUTES`，之後須重新登入。",
    responses={401: {"description": "token 無效"}, 403: {"description": "沒有已認證的裝置連線"}},
)
def refresh_login(
    claims: TokenClaims = Depends(get_connected_claims), service: AuthService = Depends(get_auth_service)
):
    return _token_response(service.refresh(claims))


@router.get(
    "/users/{username}",
    response_model=UserOut,
    summary="以帳號查詢使用者",
    responses={401: {"description": "token 無效"}, 404: {"description": "查無使用者"}},
)
def get_user(
    username: str,
    _: User = Depends(get_current_user),
    service: AuthService = Depends(get_auth_service),
):
    user = service.find_by_username(username)
    if not user:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "user not found")
    return user
