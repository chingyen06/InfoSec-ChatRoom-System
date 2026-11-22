from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import database
from app.models import User
from app.security import PasswordHasher, TokenService

password_hasher = PasswordHasher()
token_service = TokenService(settings.jwt_secret, settings.jwt_expire_minutes)
bearer_scheme = HTTPBearer()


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

    def login(self, username: str, password: str) -> str:
        user = self.find_by_username(username)
        if not user or not password_hasher.verify(password, user.password_hash):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
        return token_service.create(user.id)

    def find_by_username(self, username: str) -> User | None:
        return self._session.scalar(select(User).where(User.username == username))


def get_auth_service(session: Session = Depends(database.get_session)) -> AuthService:
    return AuthService(session)


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    session: Session = Depends(database.get_session),
) -> User:
    user_id = token_service.decode(credentials.credentials)
    user = session.get(User, user_id) if user_id else None
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")
    return user
