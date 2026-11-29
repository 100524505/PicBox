"""Cifrado simétrico autenticado con AES-256-GCM.

Todas las claves, imágenes y nombres que guarda PicBox se cifran con este módulo.
El nonce (12 bytes) se genera dentro de encrypt() con os.urandom, de modo que
nadie puede reutilizarlo ni fijarlo a mano. El resultado es nonce + texto cifrado + etiqueta (16 B).
"""

import os
import logging
log = logging.getLogger(__name__)
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_LENGTH_BITS = 256
KEY_LENGTH_BYTES = KEY_LENGTH_BITS // 8 
NONCE_LENGTH = 12 #Valor recomendado por el NIST
TAG_LENGTH = 16

class DecryptionError(Exception):
    """Fallo al descifrar: clave incorrecta, datos manipulados o contexto (AAD) distinto."""

def gen_key() -> bytes:
    return AESGCM.generate_key(bit_length=KEY_LENGTH_BITS)

def _check_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != KEY_LENGTH_BYTES:
        raise ValueError(f"La clave debe ser {KEY_LENGTH_BYTES} bytes")


def encrypt(key: bytes, data: bytes, associated_data: bytes) -> bytes:
    """Cifra y autentica data
        Devuelve nonce + ciphertext + tag.
    """
    _check_key(key)

    #Añadimos además que no pueda ser None
    if not isinstance(data, bytes) or not isinstance(associated_data, bytes):
        raise ValueError("Data y associated_data deben ser bytes")
    aesgcm = AESGCM(key)

    nonce = os.urandom(NONCE_LENGTH) #nonce generado en la función para garantizar que no se reutilice

    ciphertext = nonce + aesgcm.encrypt(nonce, data, associated_data) # nonce + ciphertext + tag (16 B)
    log.info("AES-256-GCM cifró: clave=%d bytes, nonce=%d bytes, ct=%d bytes, aad=%d bytes",
             len(key), NONCE_LENGTH, len(ciphertext), len(associated_data))
    return ciphertext


def decrypt(key: bytes, data: bytes, associated_data: bytes) -> bytes:
    """Verifica y descifra data (nonce + ciphertext + tag).
    Si falla: DecryptionError.
    """
    _check_key(key)

    if not isinstance(data, bytes) or not isinstance(associated_data, bytes):
        raise ValueError("data y associated_data deben ser bytes")
    if len(data) < NONCE_LENGTH + TAG_LENGTH:
        raise DecryptionError("Datos cifrados demasiado cortos")
    
    nonce, ciphertext = data[:NONCE_LENGTH], data[NONCE_LENGTH:]
    aesgcm = AESGCM(key)
    try:
        plain_text = aesgcm.decrypt(nonce, ciphertext, associated_data)
        log.info("AES-256-GCM descifró correctamente: %d B", len(data))
        return plain_text
    except InvalidTag:
        raise DecryptionError("Verificación fallida") from None
