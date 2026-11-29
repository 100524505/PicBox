"""Derivación de claves a partir de contraseñas con Argon2id.

Se usa para obtener el auth_hash (que se guarda) y la KEK (que no se guarda) a partir de la
contraseña del usuario, y también la clave de exportación de un paquete.
Parámetros: segunda opción recomendada por el RFC 9106.
"""

import os
import logging
log = logging.getLogger(__name__)
from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

SALT_LENGTH = 16  # longitud de la salt en bytes (128 bits)
ARGON2_ITERATIONS = 3  # número de iteraciones
ARGON2_MEMORY_COST = 1024 * 64  # memoria en KiB (64 MiB)
ARGON2_LANES = 4  # grado de paralelismo
ARGON2_LENGTH = 32  # longitud de la clave derivada en bytes (256 bits)


def gen_salt() -> bytes:
    """Generate a random salt for key derivation."""
    return os.urandom(SALT_LENGTH)

def _build(salt: bytes) -> Argon2id:
    return Argon2id(
        salt=salt,
        length=ARGON2_LENGTH,
        iterations=ARGON2_ITERATIONS,
        lanes=ARGON2_LANES,
        memory_cost=ARGON2_MEMORY_COST,       
    )

def derive_key(password: bytes, salt: bytes) -> bytes:
    _check(password, salt)
    key = _build(salt).derive(password)
    log.info("Argon2id derivó clave: %d B, memory=%d KiB, iter=%d, lanes=%d",
             len(key), ARGON2_MEMORY_COST, ARGON2_ITERATIONS, ARGON2_LANES)
    return key

def verify_key(password: bytes, salt: bytes, expected: bytes) -> bool:
    """Comprueba una contraseña contra un valor guardado"""
    _check(password, salt)
    try:
        _build(salt).verify(password, expected)  # comparación en tiempo constante
        return True
    except InvalidKey:
        return False

def _check(password: bytes, salt: bytes) -> None:
    if not isinstance(password, bytes) or len(password) == 0:
        raise ValueError("La contraseña debe ser bytes no vacíos")
    if not isinstance(salt, bytes) or len(salt) != SALT_LENGTH:
        raise ValueError(f"La salt debe ser de {SALT_LENGTH} bytes")