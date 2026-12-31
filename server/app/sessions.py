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

    def extend(self, claims: TokenClaims, lifetime: timedelta, max_lifetime: timedelta) -> LoginSession | None:
        """延後到期時間，但不超過登入起算的總時限，也不會縮短；登入已失效時回傳 None。"""
        login_id = self._session.scalar(self._active(claims).with_for_update())
        if login_id is None:
            self._session.rollback()
            return None
        login = self._session.get(LoginSession, login_id)
        limit = min(datetime.now(timezone.utc) + lifetime, login.created_at + max_lifetime)
        login.expires_at = max(login.expires_at, limit)
        self._session.commit()
        return login

    def expires_at(self, claims: TokenClaims) -> datetime | None:
        """登入的到期時間；已失效時回傳 None。"""
        login_id = self._session.scalar(self._active(claims))
        return self._session.get(LoginSession, login_id).expires_at if login_id else None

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

    def bound_to(self, device_id: uuid.UUID) -> set[uuid.UUID]:
        """曾以該裝置完成認證的登入。"""
        return set(
            self._session.scalars(
                select(LoginSessionDevice.session_id).where(LoginSessionDevice.device_id == device_id)
            )
        )

    def revoke_unbound(self, user_id: uuid.UUID, keep: uuid.UUID, now: datetime) -> set[uuid.UUID]:
        """無法確認屬於哪台裝置的登入一併失效，`keep` 除外；回傳失效的登入，由呼叫者 commit。"""
        bound = exists().where(LoginSessionDevice.session_id == LoginSession.id)
        revoked = self._session.scalars(
            update(LoginSession)
            .where(
                LoginSession.user_id == user_id,
                LoginSession.id != keep,
                LoginSession.revoked_at.is_(None),
                ~bound,
            )
            .values(revoked_at=now)
            .returning(LoginSession.id)
            .execution_options(synchronize_session=False)
        )
        return set(revoked)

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
