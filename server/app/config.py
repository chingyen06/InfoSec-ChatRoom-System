from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_JWT_SECRET_CHARS = 32


class Settings(BaseSettings):
    # 驗證失敗的訊息會進 Log，不可附上設定值
    model_config = SettingsConfigDict(hide_input_in_errors=True)

    postgres_user: str
    postgres_password: str
    postgres_db: str
    postgres_host: str = "db"
    postgres_port: int = 5432
    jwt_secret: str
    jwt_expire_minutes: int = 60
    # 同一次登入延長 token 的總時限，從輸入密碼起算
    login_max_minutes: int = Field(default=720, gt=0)
    login_attempts_per_minute: int = Field(default=10, gt=0)
    auth_requests_per_minute: int = Field(default=60, gt=0)
    ws_frames_per_second: int = Field(default=20, gt=0)
    ws_frame_burst: int = Field(default=200, gt=0)
    server_id: str = "infosec-chatroom"
    http_allowed_hosts: str = "localhost,127.0.0.1,::1,server"
    device_challenge_ttl_seconds: int = 60
    recovery_max_active_transfers: int = Field(default=4, gt=0)
    recovery_max_account_bytes: int = Field(default=32 * 1024 * 1024, gt=0)
    recovery_uploads_per_minute: int = Field(default=10, gt=0)
    recovery_requests_per_minute: int = Field(default=60, gt=0)
    recovery_upload_timeout_seconds: int = Field(default=30, gt=0)
    recovery_cleanup_interval_seconds: int = Field(default=30, gt=0)
    recovery_retention_seconds: int = Field(default=86400, gt=0)

    @field_validator("jwt_secret")
    @classmethod
    def _check_jwt_secret(cls, value: str) -> str:
        if len(value) < MIN_JWT_SECRET_CHARS or "change_me" in value.lower():
            raise ValueError(f"JWT_SECRET must be a random string of at least {MIN_JWT_SECRET_CHARS} characters")
        return value

    @property
    def plaintext_hosts(self) -> frozenset[str]:
        return frozenset(host.strip().lower() for host in self.http_allowed_hosts.split(",") if host.strip())

    @property
    def database_url(self) -> str:
        return (
            f"postgresql+psycopg://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )


settings = Settings()
