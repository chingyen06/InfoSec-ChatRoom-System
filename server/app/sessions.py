import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, exists, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import Device, LoginSession, LoginSessionDevice
from app.security import TokenClaims


class LoginSessionService:
    """登入狀態；每個 token 對應一筆紀錄，並記住以它完成認證的裝置。"""

    def __init__(self, session: Session):
        self._session = session

    def open(self, user_id: uuid.UUID, lifetime: timedelta) -> LoginSession:
        now = datetime.now(timezone.utc)
        self._session.execute(delete(LoginSession).where(LoginSession.expires_at <= now))
        login = LoginSession(user_id=user_id, created_at=now, expires_at=now + lifetime)
        self._session.add(login)
        self._session.commit()
        return login

    def is_active(self, claims: TokenClaims) -> bool:
        return self._session.scalar(self._active(claims)) is not None

    def bind_device(self, claims: TokenClaims, device_id: uuid.UUID) -> bool:
        """記錄裝置已用此登入通過認證；登入已失效時回傳 False。"""
        if self._session.scalar(self._active(claims).with_for_update()) is None:
            self._session.rollback()
            return False
        self._session.execute(
            insert(LoginSessionDevice)
            .values(session_id=claims.session_id, device_id=device_id)
            .on_conflict_do_nothing()
        )
        self._session.commit()
        return True

    def revoke_unbound(self, user_id: uuid.UUID, keep: uuid.UUID, now: datetime) -> None:
        """無法確認屬於哪台裝置的登入一併失效，`keep` 除外；由呼叫者 commit。"""
        bound = exists().where(LoginSessionDevice.session_id == LoginSession.id)
        self._session.execute(
            update(LoginSession)
            .where(
                LoginSession.user_id == user_id,
                LoginSession.id != keep,
                LoginSession.revoked_at.is_(None),
                ~bound,
            )
            .values(revoked_at=now)
            .execution_options(synchronize_session=False)
        )

    @staticmethod
    def _active(claims: TokenClaims):
        """曾以此登入認證的任一裝置被撤銷後，登入即失效。"""
        on_revoked_device = exists().where(
            LoginSessionDevice.session_id == LoginSession.id,
            Device.id == LoginSessionDevice.device_id,
            Device.revoked_at.is_not(None),
        )
        return select(LoginSession.id).where(
            LoginSession.id == claims.session_id,
            LoginSession.user_id == claims.user_id,
            LoginSession.revoked_at.is_(None),
            LoginSession.expires_at > datetime.now(timezone.utc),
            ~on_revoked_device,
        )
