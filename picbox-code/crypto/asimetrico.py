"""
Cifrado asimétrico RSA-OAEP para transportar claves pequeñas (la clave de exportación).
OAEP añade aleatoriedad y redundancia

Usar DER porque serializa directamente en bytes, es binario y más compacto (sin cabeceras) 
lo que permite guardarlo tal cual en las columnas BLOB de SQLite 
y pasarlo sin conversiones a wrap_key/unwrap_key

Usar PKCS8 pq es el estándar moderno e independiente del algoritmo 
(sirve para RSA, Ed25519, ECDSA, etc.)
"""
import logging
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .exceptions import CryptoError

log = logging.getLogger(__name__)
RSA_KEY_BITS = 2048
RSA_PUBLIC_EXPONENT = 65537  # valor recomendado 


def generar_claves() -> tuple[bytes, bytes]:
    """Genera un par RSA. Devuelve (privada_der, publica_der)."""
    private_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=RSA_KEY_BITS,
    )
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_bytes, public_bytes


def _cargar_privada(private_bytes: bytes) -> rsa.RSAPrivateKey:
    """Carga una clave privada RSA desde DER y comprueba tipo y tamaño."""
    try:
        private_key = serialization.load_der_private_key(private_bytes, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise CryptoError("Clave privada RSA no válida") from exc
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise CryptoError("La clave privada no es una clave RSA")
    if private_key.key_size < RSA_KEY_BITS:
        raise CryptoError("La clave privada RSA es demasiado pequeña")
    return private_key


def _cargar_publica(public_bytes: bytes) -> rsa.RSAPublicKey:
    """Carga una clave pública RSA desde DER y comprueba tipo y tamaño."""
    try:
        public_key = serialization.load_der_public_key(public_bytes)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise CryptoError("Clave pública RSA no válida") from exc
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise CryptoError("La clave pública no es una clave RSA")
    if public_key.key_size < RSA_KEY_BITS:
        raise CryptoError("La clave pública RSA es demasiado pequeña")
    return public_key


def _oaep() -> padding.OAEP:
    """Configuración OAEP única para cifrar y descifrar (SHA-256 y MGF1-SHA-256)."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


#cifrar la clave de exportación con la pública del destinatario.
def cifrar_clave(public_key_bytes: bytes, clave: bytes) -> bytes:
    """Cifra una clave pequeña con la clave pública RSA (OAEP-SHA256)."""
    if not isinstance(clave, bytes) or not clave:
        raise CryptoError("La clave a cifrar debe ser bytes no vacíos")
    public_key = _cargar_publica(public_key_bytes)
    try:
        result = public_key.encrypt(clave, _oaep())
        log.info("RSA-OAEP cifró clave: RSA-%d bits, plaintext=%d B, ct=%d B",
             public_key.key_size, len(clave), len(result))
        return result
    except ValueError as exc:
        raise CryptoError("No se pudo cifrar la clave") from exc


# destinatario recupera la clave de exportación con su privada
def descifrar_clave(private_key_bytes: bytes, blob: bytes) -> bytes:
    """Descifra una clave cifrada con cifrar_clave. Lanza CryptoError si algo falla (mismo error para clave equivocada y datos manipulados).
    """
    if not isinstance(blob, bytes) or not blob:
        raise CryptoError("El dato cifrado debe ser bytes no vacíos")
    private_key = _cargar_privada(private_key_bytes)
    try:
        result = private_key.decrypt(blob, _oaep())
        log.info("RSA-OAEP descifró clave correctamente: ct=%d B", len(blob))
        return result
    except ValueError:
        raise CryptoError("Error al descifrar") from None