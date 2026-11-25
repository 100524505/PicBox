"""Base de datos de PicBox (SQLite).
Solo guarda y lee datos. 
No hace criptografía: la base de datos se considera no confiable (solo entra información ya cifrada o pública)
"""

import sqlite3
from contextlib import closing
from pathlib import Path
from app.exceptions import UserExistsError

# Siempre está en la raiz del proyecto, da igual donde se ejecute
DB_PATH = Path(__file__).resolve().parent.parent / "picbox.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id                      TEXT PRIMARY KEY,
    username                TEXT NOT NULL UNIQUE,
    salt_auth               BLOB NOT NULL,
    auth_hash               BLOB NOT NULL,
    salt_kek                BLOB NOT NULL,
    sign_public_key         BLOB NOT NULL,
    sign_private_key_enc    BLOB NOT NULL,
    failed_attempts         INTEGER NOT NULL DEFAULT 0,
    locked_until            REAL NOT NULL DEFAULT 0
);
"""

def get_connection(db_path: Path = DB_PATH) -> sqlite3.Connection:
    """Abre una conexión a la DB con las claves foráneas activadas."""
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection

def init_db(db_path: Path = DB_PATH) -> None:
    """Crea las tablas si no existen"""
    with closing(get_connection(db_path)) as connection:
        with connection:
            connection.executescript(SCHEMA)

def create_user(user_id: str, username: str, salt_auth: bytes, auth_hash: bytes,
                salt_kek: bytes, sign_public_key: bytes, sign_private_key_enc: bytes, db_path: Path = DB_PATH) -> None:
    """Inserta un usuario. Lanza UserExistsError si el nombre ya está cogido."""
    try:
        with closing(get_connection(db_path)) as connection:
            with connection:
                connection.execute(
                    "INSERT INTO users (id, username, salt_auth, auth_hash, "
                    "salt_kek, sign_public_key, sign_private_key_enc) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (user_id, username, salt_auth, auth_hash, salt_kek,
                     sign_public_key, sign_private_key_enc),
                )
    except sqlite3.IntegrityError:
        raise UserExistsError("El usuario ya existe") from None

def get_user(username: str, db_path: Path = DB_PATH) -> sqlite3.Row | None:
    """Devuelve el usuario como fila, o None si no existe."""
    with closing(get_connection(db_path)) as connection:
        return connection.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

def record_failed_attempt(user_id: str, max_attempts: int, locked_until: float,
                          db_path: Path = DB_PATH) -> None:
    """Suma un intento fallido. Si alcanza max_attempts, fija locked_until."""
    with closing(get_connection(db_path)) as connection:
        with connection:
            connection.execute(
                "UPDATE users SET failed_attempts = failed_attempts + 1, "
                "locked_until = CASE WHEN failed_attempts + 1 >= ? "
                "THEN ? ELSE locked_until END WHERE id = ?",
                (max_attempts, locked_until, user_id),
            )

def reset_failed_attempts(user_id: str, db_path: Path = DB_PATH) -> None:
    """Pone a cero el contador y desbloquea la cuenta (tras un login correcto)."""
    with closing(get_connection(db_path)) as connection:
        with connection:
            connection.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = 0 "
                "WHERE id = ?",
                (user_id,),
            )
