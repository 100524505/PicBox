"""Base de datos de PicBox (SQLite).
Solo guarda y lee datos. 
No hace criptografía: la base de datos se considera no confiable (solo entra información ya cifrada o pública).

Elegimos SQLite porque es simple pero implementa el mecanismo delete on cascade, que no proporcionarían archivos json.
Además, aporta transacciones atómicas (como los inserts) en lugar de dejar estados intermedios si falla algo.
También es compatible con el tipo BLOB (con el que podemos guardar archivos grandes en bytes) vs json o csv.
Integrado desde Python 2.5, no como postgres o mysql que requieren servidor y librerías externas.
"""
# CHECK añadir tests solo para capa base de datos también 

import sqlite3
from contextlib import closing
from pathlib import Path
from app.exceptions import CollectionExistsError, UserExistsError

# Siempre está en la raiz del proyecto, da igual donde se ejecute
DB_PATH = Path(__file__).resolve().parent.parent / "picbox.db"
REVOCATION_REASONS = ("clave_comprometida", "sustituido", "cese", "sin_especificar")


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id                      TEXT PRIMARY KEY,
    username                TEXT NOT NULL UNIQUE,
    salt_auth               BLOB NOT NULL,
    auth_hash               BLOB NOT NULL,
    salt_kek                BLOB NOT NULL,
    sign_public_key         BLOB NOT NULL,
    sign_private_key_enc    BLOB NOT NULL,
    enc_public_key          BLOB NOT NULL,
    enc_private_key_enc     BLOB NOT NULL,
    sign_cert               BLOB NOT NULL, -- certificado X.509 (PEM) de la clave de firma
    enc_cert                BLOB NOT NULL, -- certificado X.509 (PEM) de la clave de cifrado
    failed_attempts         INTEGER NOT NULL DEFAULT 0,
    locked_until            REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS colecciones (
    id          TEXT PRIMARY KEY, --único
    owner_id    TEXT NOT NULL, -- id del usuario dueño
    name        TEXT NOT NULL,
    created_at  REAL NOT NULL, -- time.time()
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE (owner_id, name) -- un usuario no puede tener dos colecciones con el mismo nombre
);

CREATE TABLE IF NOT EXISTS images (
    id                  TEXT PRIMARY KEY,
    collection_id       TEXT NOT NULL,
    owner_id            TEXT NOT NULL,
    filename_enc        BLOB NOT NULL,
    size_bytes          INTEGER NOT NULL,
    sha256_ciphertext   TEXT NOT NULL,
    wrapped_file_key    BLOB NOT NULL,
    stored_path         TEXT NOT NULL,
    created_at          REAL NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (collection_id) REFERENCES colecciones(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS cert_revocados (
    serial_hex  TEXT PRIMARY KEY, -- número de serie del certificado, en hexadecimal
    revoked_at  REAL NOT NULL,    -- time.time()
    reason      TEXT NOT NULL
);

"""

# inicialización de la base de datos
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

#CRUD users
def create_user(user_id: str, username: str, salt_auth: bytes, auth_hash: bytes,
                salt_kek: bytes, sign_public_key: bytes, sign_private_key_enc: bytes,
                enc_public_key: bytes, enc_private_key_enc: bytes,
                sign_cert: bytes, enc_cert: bytes,
                db_path: Path = DB_PATH) -> None:
    """Inserta un usuario. Lanza UserExistsError si el nombre ya está cogido."""
    try:
        with closing(get_connection(db_path)) as connection:
            with connection:
                connection.execute(
                    "INSERT INTO users (id, username, salt_auth, auth_hash, "
                    "salt_kek, sign_public_key, sign_private_key_enc, " \
                    "enc_public_key, enc_private_key_enc, sign_cert, enc_cert) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (user_id, username, salt_auth, auth_hash, salt_kek,
                     sign_public_key, sign_private_key_enc, 
                     enc_public_key, enc_private_key_enc, 
                     sign_cert, enc_cert),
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

# CRUD colecciones
def create_collection(collection_id: str, owner_id: str, name: str,
                      created_at: float, db_path: Path = DB_PATH) -> None:
    
    try:
        with closing(get_connection(db_path)) as connection:
            with connection:
                connection.execute(
                    "INSERT INTO colecciones (id, owner_id, name, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (collection_id, owner_id, name, created_at),
                )
    except sqlite3.IntegrityError:
        raise CollectionExistsError("Ya existe una colección con ese nombre") from None

def get_collection(collection_id: str, owner_id: str,
                   db_path: Path = DB_PATH) -> sqlite3.Row | None:
    """Devuelve la colección si existe y es del usuario, o None."""
    with closing(get_connection(db_path)) as connection:
        return connection.execute(
            "SELECT * FROM colecciones WHERE id = ? AND owner_id = ?",
            (collection_id, owner_id),
        ).fetchone()

def list_collections_by_owner(owner_id: str,
                              db_path: Path = DB_PATH) -> list[sqlite3.Row]:
    """Devuelve las colecciones de un usuario, ordenadas siempre por fecha de creación."""
    with closing(get_connection(db_path)) as connection:
        return connection.execute(
            "SELECT * FROM colecciones WHERE owner_id = ? ORDER BY created_at",
            (owner_id,),
        ).fetchall()

def delete_collection(collection_id: str, owner_id: str,
                      db_path: Path = DB_PATH) -> list[str]:
    """Borra la colección y sus imágenes (CASCADE)
 
    Devuelve las rutas de los archivos cifrados eliminados para 
    que quien llame los borre (la base de datos no puede)
    """
    with closing(get_connection(db_path)) as connection:
        with connection:
            rows = connection.execute(
                "SELECT stored_path FROM images WHERE collection_id = ? AND owner_id = ?",
                (collection_id, owner_id),
            ).fetchall()
            connection.execute(
                "DELETE FROM colecciones WHERE id = ? AND owner_id = ?",
                (collection_id, owner_id),
            )
            return [row["stored_path"] for row in rows]

#CRUD images
def insert_image(image_id: str, collection_id: str, owner_id: str,
                 filename_enc: bytes, size_bytes: int, sha256_ciphertext: str,
                 wrapped_file_key: bytes, stored_path: str, created_at: float,
                 db_path: Path = DB_PATH) -> None:
    """Inserta bytes de una imagen ya cifrada y guardada en disco.
 
    Lanza ValueError si la colección no existe, no es del usuario o el id ya existe.
    """
    try:
        with closing(get_connection(db_path)) as connection:
            with connection:
                connection.execute(
                    "INSERT INTO images (id, collection_id, owner_id, "
                    "filename_enc, size_bytes, sha256_ciphertext, "
                    "wrapped_file_key, stored_path, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (image_id, collection_id, owner_id, filename_enc,
                     size_bytes, sha256_ciphertext, wrapped_file_key,
                     stored_path, created_at),
                )
    except sqlite3.IntegrityError:
        raise ValueError("Colección inexistente o imagen duplicada") from None

def get_image(image_id: str, owner_id: str,
              db_path: Path = DB_PATH) -> sqlite3.Row | None:
    """Devuelve la imagen si existe y es del usuario, o None."""
    with closing(get_connection(db_path)) as connection:
        return connection.execute(
            "SELECT * FROM images WHERE id = ? AND owner_id = ?",
            (image_id, owner_id),
        ).fetchone()

def list_images_by_collection(collection_id: str,
                              db_path: Path = DB_PATH) -> list[sqlite3.Row]:
    """Devuelve las imágenes de una colección.

    Ordena por `created_at, id` siempre: orden estable y reproducible, necesario
    para que el manifiesto firmado produzca siempre los mismos bytes.
    """
    with closing(get_connection(db_path)) as connection:
        return connection.execute(
            "SELECT * FROM images WHERE collection_id = ? "
            "ORDER BY created_at, id",
            (collection_id,),
        ).fetchall()

def delete_image(image_id: str, owner_id: str, db_path: Path = DB_PATH) -> str | None:
    """Borra la imagen. Devuelve la ruta del archivo para que se borre del disco, o None si no existía."""
    with closing(get_connection(db_path)) as connection:
        with connection:
            row = connection.execute(
                "SELECT stored_path FROM images WHERE id = ? AND owner_id = ?",
                (image_id, owner_id),
            ).fetchone()
            if row is None:
                return None
            connection.execute(
                "DELETE FROM images WHERE id = ? AND owner_id = ?",
                (image_id, owner_id),
            )
            return row["stored_path"]

#CRUD certificados revocados
def _serial_to_text(serial: int) -> str:
    """Serie del certificado (hasta 159 bits) -> texto hexadecimal.

    SQLite solo tiene enteros de 64 bits, así que la serie se guarda como texto.
    Guardar y consultar pasan por aquí, para que el formato sea siempre el mismo.
    """
    if not isinstance(serial, int) or serial <= 0:
        raise ValueError("La serie debe ser un entero positivo")
    return format(serial, "x")

def revoke_cert(serial: int, revoked_at: float, reason: str = "sin_especificar",
                db_path: Path = DB_PATH) -> None:
    """Marca un certificado como revocado. Si ya lo estaba, no hace nada."""
    if reason not in REVOCATION_REASONS:
        raise ValueError("Motivo de revocación no válido")
    with closing(get_connection(db_path)) as connection:
        with connection:
            connection.execute(
                "INSERT OR IGNORE INTO revoked_certs (serial_hex, revoked_at, reason) "
                "VALUES (?, ?, ?)",
                (_serial_to_text(serial), revoked_at, reason),
            )

def is_revoked(serial: int, db_path: Path = DB_PATH) -> bool:
    """True si la serie está en la lista de revocados."""
    with closing(get_connection(db_path)) as connection:
        row = connection.execute(
            "SELECT 1 FROM revoked_certs WHERE serial_hex = ?",
            (_serial_to_text(serial),),
        ).fetchone()
        return row is not None
