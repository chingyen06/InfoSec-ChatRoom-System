from fastapi import APIRouter, Depends, HTTPException, status

from app.auth import AuthService, get_auth_service, get_current_user
from app.models import User
from app.schemas import LoginRequest, RegisterRequest, TokenResponse, UserOut

router = APIRouter(tags=["auth"])


@router.post(
    "/register",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    summary="註冊",
    responses={409: {"description": "帳號已存在"}},
)
def register(body: RegisterRequest, service: AuthService = Depends(get_auth_service)):
    return service.register(body.username, body.password)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="登入並取得 JWT",
    responses={401: {"description": "帳號或密碼錯誤"}},
)
def login(body: LoginRequest, service: AuthService = Depends(get_auth_service)):
    return TokenResponse(access_token=service.login(body.username, body.password))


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
