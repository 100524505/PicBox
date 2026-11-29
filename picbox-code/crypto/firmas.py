"""Firma digital con Ed25519 (EdDSA sobre Curve25519).

Se usa para firmar el manifiesto de las colecciones exportadas. Se ha elegido porque es rápido,
usa claves y firmas cortas (32 y 64 bytes) y no depende de un nonce aleatorio: lo calcula a partir
de la clave privada y el mensaje, así que un mal generador de números aleatorios no compromete la clave.
"""

import logging
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .exceptions import CryptoError


log = logging.getLogger(__name__)
PRIVATE_KEY_LEN = 32
PUBLIC_KEY_LEN = 32 
SIGNATURE_LEN = 64
SIGN_DOMAIN = b"picbox:sig:v1:" # si se firmase otra cosa con la misma clave, la firma no sería válida o intercambiable

def generar_claves() -> tuple[bytes, bytes]:
    """ Devuelve un par de claves (privada y pública) para el algoritmo Ed25519
    """
    private_key = Ed25519PrivateKey.generate()
    private_key_bytes = private_key.private_bytes_raw()
    public_key = private_key.public_key()
    public_key_bytes = public_key.public_bytes_raw()
    return private_key_bytes, public_key_bytes

def _payload(data, context):
    """Liga la firma al contexto"""
    if not isinstance(data, bytes):
        raise CryptoError("Data debe ser bytes")
    if not isinstance(context, str) or not context or "\x00" in context:
        raise CryptoError("Context debe ser un str no vacío sin bytes nulos")
    return SIGN_DOMAIN + context.encode("utf-8") + b"\x00" + data

def firmar_mensaje(private_key_bytes: bytes, mensaje: bytes, context: str) -> bytes:
    """ Firma un mensaje utilizando la clave privada y devuelve la firma en bytes de dicho mensaje
    """
    try:
        private_key = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    except (ValueError, TypeError) as exc:
        raise CryptoError("Clave privada de firma no válida") from exc
    
    firma = private_key.sign(_payload(mensaje, context))
    log.info("Ed25519 firmó: firma=%d B, contexto=%s", len(firma), context)
    return firma
    
def verify(public_key_bytes: bytes, mensaje: bytes, firma: bytes, context: str) -> bool:
    """ Verifica la firma de un mensaje con la clave pública y devuelve True si la firma es válida, False en caso contrario.
    """
    try:
        public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
    except (ValueError, TypeError) as exc:
        raise CryptoError("Clave pública de firma no válida") from exc
    
    try:
        public_key.verify(firma, _payload(mensaje, context))
        log.info("Ed25519 verificó correctamente: firma=%d B", len(firma))
        return True
    except InvalidSignature:
        return False
    except Exception as exc:
        return False

