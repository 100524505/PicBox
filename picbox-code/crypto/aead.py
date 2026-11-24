import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_LENGHT_BITS = 256
KEY_LENGHT_BYTES = KEY_LENGHT_BITS // 8 
NONCE_LENGTH = 12
TAG_LENGTH = 16

class DecryptionError(Exception):
    """Fallo al descifrar: clave incorrecta, datos manipulados o contexto (AAD) distinto."""

def gen_key() -> bytes:
    return AESGCM.generate_key(bit_length=KEY_LENGHT_BITS)

key = AESGCM.generate_key(bit_length=256) 

def _check_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != KEY_LENGHT_BYTES:
        raise ValueError("La clave debe ser {KEY_LENGTH_BYTES} bytes")

def encrypt(key: bytes, data: bytes, associated_data: bytes) -> bytes:
    """Cifra y autentica `data`. El nonce lo genera esta función, nunca quien llama.

        Devuelve nonce || ciphertext || tag.
    """
    _check_key(key)
    if not isinstance(data, bytes) or not isinstance(associated_data, bytes):
        raise ValueError("data y associated_data deben ser bytes")
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_LENGTH)                        # nuevo en CADA cifrado
    ct = aesgcm.encrypt(nonce, data, associated_data)       # ct = ciphertext || tag (16 B)
    return nonce + ct

def decrypt(key: bytes, data: bytes, associated_data: bytes) -> bytes:
    """Verifica y descifra `data` (nonce || ciphertext || tag).

    Ante cualquier fallo lanza DecryptionError, sin devolver datos parciales.
    """
    _check_key(key)
    if not isinstance(data, bytes) or not isinstance(associated_data, bytes):
        raise ValueError("data y associated_data deben ser bytes")
    if len(data) < NONCE_LENGTH + TAG_LENGTH:
        raise DecryptionError("Datos cifrados demasiado cortos")
    nonce, ct = data[:NONCE_LENGTH], data[NONCE_LENGTH:]
    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(nonce, ct, associated_data)
    except InvalidTag:
        raise DecryptionError("Verificación fallida: datos manipulados, clave o contexto incorrectos") from None
        