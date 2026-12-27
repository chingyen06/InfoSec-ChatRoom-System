from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    postgres_user: str
    postgres_password: str
    postgres_db: str
    postgres_host: str = "db"
    postgres_port: int = 5432
    jwt_secret: str
    jwt_expire_minutes: int = 60
    server_id: str = "infosec-chatroom"
    device_challenge_ttl_seconds: int = 60
    recovery_max_active_transfers: int = Field(default=4, gt=0)
    recovery_max_account_bytes: int = Field(default=32 * 1024 * 1024, gt=0)
    recovery_uploads_per_minute: int = Field(default=10, gt=0)
    recovery_requests_per_minute: int = Field(default=60, gt=0)
    recovery_upload_timeout_seconds: int = Field(default=30, gt=0)
    recovery_cleanup_interval_seconds: int = Field(default=30, gt=0)
    recovery_retention_seconds: int = Field(default=86400, gt=0)

    @property
    def database_url(self) -> str:
        return (
            f"postgresql+psycopg://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )


settings = Settings()
