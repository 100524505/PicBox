"""Registro y autenticación de usuarios."""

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
            
