from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import database
from app.models import LoginSession, User
from app.security import PasswordHasher, TokenClaims, TokenService
from app.sessions import LoginSessionService

password_hasher = PasswordHasher()
token_service = TokenService(settings.jwt_secret, settings.jwt_expire_minutes)
LOGIN_MAX_LIFETIME = timedelta(minutes=settings.login_max_minutes)
bearer_scheme = HTTPBearer()


@dataclass(frozen=True)
class IssuedToken:
    access_token: str
    expires_in: int


def issue_token(login: LoginSession) -> IssuedToken:
    remaining = login.expires_at - datetime.now(timezone.utc)
    token = token_service.create(TokenClaims(login.user_id, login.id), login.expires_at)
    return IssuedToken(token, max(0, int(remaining.total_seconds())))


class AuthService:
    def __init__(self, session: Session):
        self._session = session

    def register(self, username: str, password: str) -> User:
        if self.find_by_username(username):
            raise HTTPException(status.HTTP_409_CONFLICT, "username already exists")
        user = User(username=username, password_hash=password_hasher.hash(password))
        self._session.add(user)
        self._session.commit()
        self._session.refresh(user)
        return user

    def login(self, username: str, password: str) -> IssuedToken:
        user = self.find_by_username(username)
        if not user or not password_hasher.verify(password, user.password_hash):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
        login = LoginSessionService(self._session).open(user.id, token_service.lifetime)
        return issue_token(login)

    def refresh(self, claims: TokenClaims) -> IssuedToken:
        login = LoginSessionService(self._session).extend(claims, token_service.lifetime, LOGIN_MAX_LIFETIME)
        if login is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")
        return issue_token(login)

    def find_by_username(self, username: str) -> User | None:
        return self._session.scalar(select(User).where(User.username == username))


def get_auth_service(session: Session = Depends(database.get_session)) -> AuthService:
    return AuthService(session)


def authenticate(session: Session, token: str) -> TokenClaims | None:
    claims = token_service.decode(token)
    return claims if claims and LoginSessionService(session).is_active(claims) else None


def authenticate_token(token: str) -> TokenClaims | None:
    """供非同步端點在 threadpool 呼叫，不佔用整個請求期間的資料庫連線。"""
    with database.session_factory() as session:
        return authenticate(session, token)


def get_current_claims(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    session: Session = Depends(database.get_session),
) -> TokenClaims:
    claims = authenticate(session, credentials.credentials)
    if claims is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")
    return claims


def get_current_user(
    claims: TokenClaims = Depends(get_current_claims),
    session: Session = Depends(database.get_session),
) -> User:
    user = session.get(User, claims.user_id)
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")
    return user
