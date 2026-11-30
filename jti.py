import sqlite3
import time
from settings import DB_PATH, JWT_INTITAL
from flask import current_app as app
import uuid


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS issued_jtis (
                jti TEXT PRIMARY KEY CHECK(length(jti) = 36),
                expires_at INTEGER NOT NULL
            ) STRICT;
        """)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_expires_at ON issued_jtis(expires_at);"
        )


def create_jti(expires_in=JWT_INTITAL):
    try:
        jti = str(uuid.uuid4())
        expires_at = int(time.time()) + expires_in
        with sqlite3.connect(DB_PATH) as conn:
            r = conn.execute(
                "INSERT INTO issued_jtis (jti, expires_at) VALUES (?, ?)",
                (jti, int(expires_at))
            )
            if r.rowcount == 1:
                return jti

    except Exception as e:
        app.logger.exception("Error creating JTI")

    raise sqlite3.OperationalError(f"Unexpected results from SQL transaction, bailing")


def redeem_jti(jti: str) -> dict:
    try:
        # Verify jti
        parsed_uuid = uuid.UUID(str(jti), version=4)
        if str(parsed_uuid) != jti:
            app.logger.error("Non-canonical UUID: {}".format(uuid))
            return False

    except (ValueError, TypeError):
        app.logger.exception("Invalid JTI format: {}".format(uuid))
        return False
    except Exception as e:
        app.logger.exception("Error checking JTI: {}".format(e))
        return False

    try:
        with sqlite3.connect(DB_PATH, isolation_level="IMMEDIATE") as conn:
            now_ts = int(time.time())
            # Remove all expired
            conn.execute("DELETE FROM issued_jtis WHERE expires_at < ?", (now_ts,))

            cursor = conn.execute(
                """
                DELETE FROM issued_jtis
                WHERE jti = ?
                  AND expires_at >= ?
                """,
                (str(parsed_uuid), now_ts),
            )

            if cursor.rowcount == 0:
                app.logger.error("Token is invalid, already used, or expired")
            elif cursor.rowcount == 1:  # Excactly one valid jti deleted
                return True
    except Exception as e:
        app.logger.exception("Error looking up jti for user")

    return False
