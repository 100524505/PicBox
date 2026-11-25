"""Registro y autenticación de usuarios."""

from pathlib import Path
import time
import uuid
import re
from dataclasses import dataclass, field

from app import db, keys
from app.exceptions import (AccountLockedError, AuthError,
                            InvalidUsernameError, WeakPasswordError)
from crypto import aead, firmas, kdf

PASSWORD_MIN_LENGTH = 15 # Recomendado NIST
PASSWORD_MAX_LENGTH = 128
USERNAME_MIN_LENGTH = 3
USERNAME_MAX_LENGTH = 32
MAX_FAILED_ATTEMPTS = 5
LOCK_SECONDS = 300

USERNAME_ALLOWED = re.compile(r"[a-z0-9_.-]+") # Limitar caracteres usuario???

AUTH_ERROR_MESSAGE = "Usuario o contraseña incorrectos" 

@dataclass(frozen=True)
class Session:
    """Sesión de un usuario autenticado. Vive solo en memoria."""
    user_id: str
    username: str
    sign_public_key: bytes
    kek: bytes = field(repr=False)
    sign_private_key: bytes = field(repr=False)

def _check_username(username: str) -> str:
    """Limpia y valida el nombre del usuario. Devuelve la versión normalizada"""
    if not isinstance(username, str):
        raise InvalidUsernameError("El nombre de usuario debe ser texto.")
    username = username.strip().lower() # No distingue mayúsculas y minúsculas para evitar suplantaciones
    if not USERNAME_MIN_LENGTH <= len(username) <= USERNAME_MAX_LENGTH:
        raise InvalidUsernameError(
            f"El nombre debe tener entre {USERNAME_MIN_LENGTH} "
            f"y {USERNAME_MAX_LENGTH} caracteres")
    if not USERNAME_ALLOWED.fullmatch(username):
        raise InvalidUsernameError(
            "Solo se permiten letras, números, '.', '_' y '-' (sin acentos)")
    return username

def _check_password(password: str, username: str) -> None:
    """Comprueba la contraseña"""
    if not isinstance(password, str):
        raise WeakPasswordError("La contraseña debe ser texto")
    if not PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH:
            raise WeakPasswordError(
                f"La contraseña debe tener entre {PASSWORD_MIN_LENGTH} "
                f"y {PASSWORD_MAX_LENGTH} caracteres")
    if username in password.lower():
         raise WeakPasswordError(
            "La contraseña no puede contener el nombre de usuario")
            
def register(username: str, password: str, db_path: Path = db.DB_PATH) -> None:
    """Registra un usuario nuevo"""

    # 1. Validación
    username = _check_username(username)
    _check_password(password, username)
    password_bytes = password.encode("utf-8")

    # 2. Identificador
    user_id = uuid.uuid4().hex
    salt_auth = kdf.gen_salt()
    salt_kek = kdf.gen_salt()

    # 3. Dos derivaciones distintas de la misma contraseña
    auth_hash = kdf.derive_key(password_bytes, salt_auth) # se guarda
    kek = keys.derive_kek(password_bytes, salt_kek) # no se guarda

    # 4. Claves de firma: la privada se guarda cifrada con la KEK
    private_key, public_key = firmas.generar_claves()
    private_key_enc = keys.wrap_key(
        kek, private_key, keys.aad_sign_key(user_id))

    # 5. Guardar (la restricción UNIQUE detecta usuarios repetidos)
    db.create_user(user_id, username, salt_auth, auth_hash, salt_kek,
                   public_key, private_key_enc, db_path)

def login(username: str, password: str, db_path: Path = db.DB_PATH):
    """Autentica a un usuario y devuelve su Session."""

    # 1. Entradas mal formadas
    try:
        username = _check_username(username)
    except InvalidUsernameError:
        raise AuthError(AUTH_ERROR_MESSAGE) from None
    if not isinstance(password, str) or not password:
        raise AuthError(AUTH_ERROR_MESSAGE)
    password_bytes = password.encode("utf-8")

    # 2. Usuario inexistente
    user = db.get_user(username, db_path)
    if user is None:
        kdf.derive_key(password_bytes, kdf.gen_salt())  # gasta el mismo tiempo --> timing attack
        raise AuthError(AUTH_ERROR_MESSAGE)

    # 3. Cuenta bloqueada: se comprueba antes de mirar la contraseña
    if user["locked_until"] > time.time():
        raise AccountLockedError(
            "Cuenta bloqueada temporalmente por demasiados intentos")

    # 4. Comprobar la contraseña
    if not kdf.verify_key(password_bytes, user["salt_auth"], user["auth_hash"]):
        db.record_failed_attempt(user["id"], MAX_FAILED_ATTEMPTS,
                                 time.time() + LOCK_SECONDS, db_path)
        raise AuthError(AUTH_ERROR_MESSAGE)

    # 5. Contraseña correcta: derivar KEK y abrir la clave de firma
    kek = keys.derive_kek(password_bytes, user["salt_kek"])
    try:
        sign_private_key = keys.unwrap_key(
            kek, user["sign_private_key_enc"], keys.aad_sign_key(user["id"]))
    except aead.DecryptionError:
        raise AuthError(AUTH_ERROR_MESSAGE) from None  # datos manipulados

    # 6. Login completo: poner a cero los intentos y crear la sesión
    db.reset_failed_attempts(user["id"], db_path)
    return Session(
        user_id=user["id"],
        username=user["username"],
        sign_public_key=bytes(user["sign_public_key"]),
        kek=kek,
        sign_private_key=sign_private_key,
    )
