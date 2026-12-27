from abc import ABC, abstractmethod

from sqlalchemy import Connection, Engine, text

MIGRATION_LOCK_ID = 0x1F5EC0DE


class Migration(ABC):
    version: int
    description: str

    @abstractmethod
    def apply(self, connection: Connection) -> None: ...


class AddMessageSessionId(Migration):
    version = 1
    description = "messages.session_id 與 (sender_device_id, recipient_device_id, session_id, sequence) 唯一限制"

    LEGACY_CONSTRAINT = "messages_sender_device_id_recipient_device_id_sequence_key"
    CONSTRAINT = "uq_messages_device_session_sequence"

    def apply(self, connection: Connection) -> None:
        connection.execute(text("ALTER TABLE messages ADD COLUMN IF NOT EXISTS session_id UUID"))
        connection.execute(text(f"ALTER TABLE messages DROP CONSTRAINT IF EXISTS {self.LEGACY_CONSTRAINT}"))
        if not self._constraint_exists(connection):
            connection.execute(
                text(
                    f"ALTER TABLE messages ADD CONSTRAINT {self.CONSTRAINT} "
                    "UNIQUE (sender_device_id, recipient_device_id, session_id, sequence)"
                )
            )
        connection.execute(text("CREATE INDEX IF NOT EXISTS ix_messages_session_id ON messages (session_id)"))

    def _constraint_exists(self, connection: Connection) -> bool:
        return bool(
            connection.scalar(
                text(
                    "SELECT 1 FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace "
                    "WHERE c.conname = :name AND n.nspname = current_schema()"
                ),
                {"name": self.CONSTRAINT},
            )
        )


class AddMessageDeliveredAt(Migration):
    version = 2
    description = "messages.delivered_at"

    def apply(self, connection: Connection) -> None:
        connection.execute(text("ALTER TABLE messages ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ"))


MIGRATIONS: tuple[Migration, ...] = (AddMessageSessionId(), AddMessageDeliveredAt())


class SchemaMigrator:
    """依版本號套用尚未執行的 migration；以 advisory lock 避免多個行程同時執行。"""

    def __init__(self, migrations: tuple[Migration, ...] = MIGRATIONS):
        self._migrations = tuple(sorted(migrations, key=lambda migration: migration.version))

    def run(self, engine: Engine) -> list[int]:
        with engine.begin() as connection:
            return self.run_on(connection)

    def run_on(self, connection: Connection) -> list[int]:
        connection.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": MIGRATION_LOCK_ID})
        connection.execute(
            text(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version INTEGER PRIMARY KEY, description TEXT NOT NULL, "
                "applied_at TIMESTAMPTZ NOT NULL DEFAULT now())"
            )
        )
        applied = set(connection.scalars(text("SELECT version FROM schema_migrations")))
        newly_applied = []
        for migration in self._migrations:
            if migration.version in applied:
                continue
            migration.apply(connection)
            connection.execute(
                text("INSERT INTO schema_migrations (version, description) VALUES (:version, :description)"),
                {"version": migration.version, "description": migration.description},
            )
            newly_applied.append(migration.version)
        return newly_applied
