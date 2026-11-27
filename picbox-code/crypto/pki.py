# PKI de PicBox: CA autofirmada y certificados X.509 de usuario

import os
import subprocess
import sys
import hmac
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID

from . import aead, kdf
from .exceptions import CryptoError

# Constantes
CA_KEY_FILENAME = "ca_key.enc"
CA_CERT_FILENAME = "ca_cert.pem"

CA_VALIDITY_DAYS = 3650     # 10 años: una CA vive más que sus usuarios
USER_VALIDITY_DAYS = 365    # 1 año
CLOCK_SKEW = timedelta(minutes=5)   # margen de reloj 

USAGE_SIGN = "sign"         # cert para clave Ed25519 de firma
USAGE_ENC = "enc"           # cert para clave RSA de cifrado

CA_COMMON_NAME = "PicBox Root CA"
ORG_NAME = "PicBox"
CA_KEY_AAD = b"picbox:ca_key:v1"

CA_PASSPHRASE_MIN_LENGTH = 15   # misma longitud mínima que la contraseña de usuario

# Identidad del usuario dentro del certificado (extensión SAN, tipo URI)
USER_URI_PREFIX = "picbox:user:"
MAX_SERIAL_BITS = 159           # RFC 5280, 4.1.2.2: máximo 20 octetos (la librería usa 159 bits)

# Inicialización de la CA
def init_ca(ca_dir: Path, passphrase: str) -> str:
    """Genera la CA autofirmada si no existe. Devuelve el fingerprint SHA-256 en hex.
    Guarda en el directorio indicado ca_key.enc (clave privada Ed25519) y ca_cert.pem (certificado autofirmado)
    """
    ca_dir = Path(ca_dir)
    ca_dir.mkdir(parents=True, exist_ok=True)
    key_path = ca_dir / CA_KEY_FILENAME
    cert_path = ca_dir / CA_CERT_FILENAME

    if key_path.exists() or cert_path.exists():
        raise CryptoError(
            f"La CA ya existe en {ca_dir}; borra esa carpeta antes de reinicializarla"
        )
    passphrase_bytes = _check_ca_passphrase(passphrase)

    # Clave de la CA Ed25519 (autofirmada)
    ca_key = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, CA_COMMON_NAME),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG_NAME),
    ])
    
    now = datetime.now(timezone.utc) # a partir de la versión 42 se comprueba la zona horaria

    # certificado.
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - CLOCK_SKEW)
        .not_valid_after(now + timedelta(days=CA_VALIDITY_DAYS))

        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0),
            critical=True,
        ) # la CA solo firma certificados finales, no permite la aparición de intermedios 
        
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        ) # la clave es exclusivamente para firmar certificados
        
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        ) # SKI como índice de la CA para referenciarla, estándar X.509
        
        .sign(private_key=ca_key, algorithm=None)
    )

    # guardamos la clave privada cifrada
    _save_ca_key_encrypted(ca_key, key_path, passphrase_bytes)

    # certificado público.
    cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    fp = ca_cert.fingerprint(hashes.SHA256()).hex()
    return fp

# emisión de certificados de usuario
def issue_user_cert(ca_key_path: Path, ca_cert_path: Path,
                    username: str, public_key_raw: bytes,
                    usage: str, passphrase: str,
                    days: int = USER_VALIDITY_DAYS) -> bytes:
    """Emite un certificado de usuario firmado por la CA. Devuelve PEM.
    """
    if not isinstance(username, str) or not username:
        raise CryptoError("username debe ser str no vacío")
    if usage not in (USAGE_SIGN, USAGE_ENC):
        raise CryptoError(f"usage debe ser '{USAGE_SIGN}' o '{USAGE_ENC}'")

    passphrase_bytes = _check_ca_passphrase(passphrase)
    ca_key = _load_ca_key(Path(ca_key_path), passphrase_bytes)
    ca_cert = load_cert(Path(ca_cert_path).read_bytes())

    # cargar la clave pública y diferenciar entre usos de la clave
    if usage == USAGE_SIGN:
        if not isinstance(public_key_raw, bytes) or len(public_key_raw) != 32:
            raise CryptoError("Clave pública Ed25519 debe ser 32 bytes")
        try:
            user_pub = ed25519.Ed25519PublicKey.from_public_bytes(public_key_raw)
        except UnsupportedAlgorithm as exc:
            raise CryptoError("Ed25519 no soportado por la librería") from exc
        key_usage = x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        )
    else:  # USAGE_ENC (porque se validó anteriormente que sean las dos únicas posibilidades)
        try:
            user_pub = serialization.load_der_public_key(public_key_raw)
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise CryptoError("Clave pública RSA (DER) no válida") from exc
        if not isinstance(user_pub, rsa.RSAPublicKey):
            raise CryptoError("La clave pública no es RSA")
        key_usage = x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=True,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        )

    # construir el cert.
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, username),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG_NAME),
    ])
    now = datetime.now(timezone.utc)

    user_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(user_pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - CLOCK_SKEW)
        .not_valid_after(now + timedelta(days=days))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        ) # el certificado de usuario no es una CA
        .add_extension(key_usage, critical=True)
        .add_extension(
            x509.SubjectAlternativeName([
                x509.UniformResourceIdentifier(user_uri(username))
            ]),
            critical=False,
        ) # identidad del usuario: debe coincidir con el CN al verificar
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(user_pub),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()
            ),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=None)
    )
    return user_cert.public_bytes(serialization.Encoding.PEM)

# verificación de certificados de usuario
def verify_user_cert(cert_pem: bytes, ca_cert_pem: bytes,
                     usage: str, expected_username: str,
                     pinned_fingerprint: str) -> x509.Certificate:
    """Verifica un certificado de usuario contra la CA y devuelve el certificado

    Comprueba:
      1. La CA es válida (ca=True, key_cert_sign=True, no expirada).
      2. El certificado verifica contra la CA (verify_directly_issued_by).
      3. El certificado no es una CA.
      4. Está dentro de su periodo de validez.
      5. El KeyUsage coincide con el uso definido.
      6. El número de serie es válido (positivo y de <= 159 bits).
      7. La identidad (CN y SAN) es la del usuario esperado.

    Lanza CryptoError.
    """

    if usage not in (USAGE_SIGN, USAGE_ENC):
        raise CryptoError(f"usage debe ser '{USAGE_SIGN}' o '{USAGE_ENC}'")

    if not isinstance(expected_username, str) or not expected_username:
        raise CryptoError("expected_username debe ser str no vacío")

    cert = load_cert(cert_pem)
    ca_cert = load_cert(ca_cert_pem)
    
    _check_pinned_ca(ca_cert, pinned_fingerprint)
    _verify_ca_cert(ca_cert)

    try:
        cert.verify_directly_issued_by(ca_cert)
    except (ValueError, TypeError, InvalidSignature) as exc:
        raise CryptoError("Certificado no válido") from exc

    _check_serial(cert) 

    try:
        bc = cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
    except x509.ExtensionNotFound as exc:
        raise CryptoError("Certificado no válido") from exc
    if bc.ca: # el certificado de usuario no puede ser una CA
        raise CryptoError("Certificado no válido")

    now = datetime.now(timezone.utc)
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        raise CryptoError("Certificado no válido")

    _check_usage(cert, usage)
    _check_identity(cert, expected_username)
    return cert

# HE MIRADO HASTA AQUI
# A PARTIR DE AQUÍ SON LOS MÉTODOS AUXILIARES 
# ENTRE OTRAS COSAS HAY QUE QUITAR LAS COSAS DE LOG O IMPORTARLO (de momento lo he ido quitando de todos los métodos)

# Helpers públicos
# ─────────────────────────────────────────────────────────────────
def load_cert(pem: bytes) -> x509.Certificate:
    """Carga un certificado PEM. Lanza CryptoError si no es válido."""
    try:
        return x509.load_pem_x509_certificate(pem)
    except (ValueError, TypeError) as exc:
        raise CryptoError("PEM de certificado no válido") from exc


def user_uri(username: str) -> str:
    """URI de identidad que va en el SAN: picbox:user:<username>."""
    return USER_URI_PREFIX + username


def fingerprint(cert_pem: bytes) -> str:
    """SHA-256 hex del certificado. Es el valor que se PINNEA."""
    return load_cert(cert_pem).fingerprint(hashes.SHA256()).hex()

# Se puede borrar??????? fingerprint_colon
def fingerprint_colon(cert_pem: bytes) -> str:
    """SHA-256 en formato openssl (AA:BB:CC:...). Para mostrar al usuario."""
    raw = load_cert(cert_pem).fingerprint(hashes.SHA256())
    return ":".join(f"{b:02X}" for b in raw)


def extract_ed25519_public_key(cert: x509.Certificate) -> bytes:
    """Extrae la clave pública Ed25519 (32 B raw)."""
    pub = cert.public_key()
    if not isinstance(pub, ed25519.Ed25519PublicKey):
        raise CryptoError("El certificado no contiene una clave Ed25519")
    return pub.public_bytes_raw()


def extract_rsa_public_key_der(cert: x509.Certificate) -> bytes:
    """Extrae la clave pública RSA (DER SubjectPublicKeyInfo)."""
    pub = cert.public_key()
    if not isinstance(pub, rsa.RSAPublicKey):
        raise CryptoError("El certificado no contiene una clave RSA")
    return pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

# Quizas borrar
def extract_username(cert: x509.Certificate) -> str:
    """Devuelve el CN del cert (el username del usuario)."""
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not attrs:
        raise CryptoError("Certificado sin COMMON_NAME")
    return attrs[0].value


# ─────────────────────────────────────────────────────────────────
# Helpers internos: passphrase y cifrado de la CA
# ─────────────────────────────────────────────────────────────────
def _check_ca_passphrase(passphrase: str) -> bytes:
    """Valida la passphrase de la CA y la devuelve en bytes."""
    if not isinstance(passphrase, str):
        raise CryptoError("La passphrase de la CA debe ser texto")
    if len(passphrase) < CA_PASSPHRASE_MIN_LENGTH:
        raise CryptoError(
            f"La passphrase de la CA debe tener al menos "
            f"{CA_PASSPHRASE_MIN_LENGTH} caracteres"
        )
    return passphrase.encode("utf-8")


def _save_ca_key_encrypted(private_key: ed25519.Ed25519PrivateKey,
                            path: Path, passphrase_bytes: bytes) -> None:
    """Cifra la clave PKCS#8 con Argon2id + AES-GCM y la guarda en `path`.

    Formato del blob:
        salt(16) ‖ nonce(12) ‖ ciphertext ‖ tag(16)
    """
    # 1. Serializar la clave como PKCS#8 PEM (sin cifrar, la ciframos nosotros).
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    # 2. Salt fresco para Argon2id.
    salt = kdf.gen_salt()

    # 3. KEK = Argon2id(passphrase, salt). 32 B, memory-hard.
    kek = kdf.derive_key(passphrase_bytes, salt)

    # 4. AES-256-GCM con AAD "picbox:ca_key:v1".
    encrypted = aead.encrypt(kek, pem, CA_KEY_AAD)

    # 5. Empaquetar y escribir con permisos restrictivos.
    blob = salt + encrypted
    _write_private_file(path, blob)


def _load_ca_key(path: Path, passphrase_bytes: bytes) -> ed25519.Ed25519PrivateKey:
    """Carga y descifra la clave privada de la CA."""
    if not path.exists():
        raise CryptoError(f"No se encuentra la clave de la CA en {path}")

    try:
        blob = path.read_bytes()
    except OSError as exc:
        raise CryptoError("No se pudo leer la clave de la CA") from exc

    min_len = kdf.SALT_LENGTH + aead.NONCE_LENGTH + aead.TAG_LENGTH
    if len(blob) < min_len:
        raise CryptoError("Fichero de clave de la CA corrupto o inválido")

    # 1. Separar salt y blob cifrado.
    salt = blob[:kdf.SALT_LENGTH]
    encrypted = blob[kdf.SALT_LENGTH:]

    # 2. Re-derivar la KEK con la passphrase y el salt.
    kek = kdf.derive_key(passphrase_bytes, salt)

    # 3. Descifrar. Si el tag no valida: passphrase incorrecta o corrupción.
    try:
        pem = aead.decrypt(kek, encrypted, CA_KEY_AAD)
    except aead.DecryptionError:
        # No distinguimos "passphrase incorrecta" de "fichero corrupto".
        raise CryptoError("Passphrase incorrecta o fichero corrupto") from None

    # 4. Parsear el PEM PKCS#8 resultante.
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except (ValueError, TypeError) as exc:
        raise CryptoError("Clave de la CA no válida") from exc
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise CryptoError("La CA no usa Ed25519")
    return key


# ─────────────────────────────────────────────────────────────────
# Helpers internos: verificación de la CA
# ─────────────────────────────────────────────────────────────────
def _verify_ca_cert(ca_cert: x509.Certificate) -> None:
    """Verifica que el certificado recibido es una CA válida y no expirada.

    Comprueba ca=True, key_cert_sign=True y validez temporal. El pinning
    (que sea LA CA de PicBox) se comprueba aparte, comparando su huella.
    """
    try:
        bc = ca_cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
    except x509.ExtensionNotFound as exc:
        raise CryptoError("CA no válida") from exc
    if not bc.ca:
        raise CryptoError("CA no válida")

    try:
        ku = ca_cert.extensions.get_extension_for_class(
            x509.KeyUsage
        ).value
    except x509.ExtensionNotFound as exc:
        raise CryptoError("CA no válida") from exc
    if not ku.key_cert_sign:
        raise CryptoError("CA no válida")

    now = datetime.now(timezone.utc)
    if not (ca_cert.not_valid_before_utc <= now <= ca_cert.not_valid_after_utc):
        raise CryptoError("CA no válida")


"""def _check_usage(cert: x509.Certificate, expected_usage: str) -> None:
    Verifica que el KeyUsage coincide con `expected_usage`.
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound as exc:
        log.warning("Cert sin KeyUsage")
        raise CryptoError("Certificado no válido") from exc

    if expected_usage == USAGE_SIGN:
        ok = ku.digital_signature and not ku.key_encipherment
    else:  # USAGE_ENC
        ok = ku.key_encipherment and not ku.digital_signature

    if not ok:
        log.warning(
            "KeyUsage no coincide: esperado=%s, digital_signature=%s, "
            "key_encipherment=%s",
            expected_usage, ku.digital_signature, ku.key_encipherment,
        )
        raise CryptoError("Certificado no válido")

    if ku.key_cert_sign:
        log.warning("El cert de usuario tiene key_cert_sign=True")
        raise CryptoError("Certificado no válido")
"""

# En vez de mirar bits sueltos, saca el conjunto de bits activos y exige que sea exactamente el esperado
def _check_usage(cert: x509.Certificate, expected_usage: str) -> None:
    """Verifica que el KeyUsage es EXACTAMENTE el del uso esperado.

    sign -> solo digital_signature. enc -> solo key_encipherment.
    """
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise CryptoError("Certificado no válido") from exc

    flags = {
        "digital_signature": ku.digital_signature,
        "content_commitment": ku.content_commitment,
        "key_encipherment": ku.key_encipherment,
        "data_encipherment": ku.data_encipherment,
        "key_agreement": ku.key_agreement,
        "key_cert_sign": ku.key_cert_sign,
        "crl_sign": ku.crl_sign,
    }
    wanted = "digital_signature" if expected_usage == USAGE_SIGN else "key_encipherment"
    activos = {name for name, on in flags.items() if on}
    if activos != {wanted}:
        raise CryptoError("Certificado no válido")


def _check_serial(cert: x509.Certificate) -> None:
    """Condición 2 (ID del certificado): serie positiva y de <= 159 bits."""
    serial = cert.serial_number
    if serial <= 0 or serial.bit_length() > MAX_SERIAL_BITS:
        raise CryptoError("Certificado no válido")

def _check_pinned_ca(ca_cert: x509.Certificate, pinned_fingerprint: str) -> None:
    """Condición 6 (cadena de certificado): la CA recibida es la CA de PicBox.

    Compara la huella SHA-256 del certificado de la CA con la huella fijada.
    """
    if not isinstance(pinned_fingerprint, str) or not pinned_fingerprint:
        raise CryptoError("pinned_fingerprint debe ser str no vacío")
    actual = ca_cert.fingerprint(hashes.SHA256()).hex()
    if not hmac.compare_digest(actual, pinned_fingerprint.lower()):
        raise CryptoError("CA no reconocida")


def _check_identity(cert: x509.Certificate, expected_username: str) -> None:
    """Condición 5 (CN = SAN = usuario esperado).

    - CN: exactamente un atributo COMMON_NAME igual al usuario esperado.
    - SAN: exactamente una URI y es picbox:user:<usuario esperado>.
    """
    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(cns) != 1 or cns[0].value != expected_username:
        raise CryptoError("Certificado no válido")

    try:
        san = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    except x509.ExtensionNotFound as exc:
        raise CryptoError("Certificado no válido") from exc

    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    if len(san) != 1 or uris != [user_uri(expected_username)]:
        raise CryptoError("Certificado no válido")

# ─────────────────────────────────────────────────────────────────
# Helpers internos: escritura con permisos restrictivos
# ─────────────────────────────────────────────────────────────────
def _write_private_file(path: Path, data: bytes) -> None:
    """Escribe un fichero de secretos con permisos restrictivos por SO.

    POSIX (Linux/macOS): permisos 600 desde la creación con `os.open`,
    sin ventana de exposición.

    Windows: se escribe y a continuación se restringe con `icacls` al
    usuario actual (`DOMINIO\\usuario:F`). Existe una ventana breve
    entre la escritura y la restricción; para producción de alta
    seguridad, usar DPAPI o una ACL nativa.
    """
    if sys.platform == "win32":
        _write_private_file_windows(path, data)
    else:
        _write_private_file_posix(path, data)


def _write_private_file_posix(path: Path, data: bytes) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:   # cierra el descriptor al salir
        f.write(data)


def _write_private_file_windows(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    user = os.environ.get("USERNAME")
    domain = os.environ.get("USERDOMAIN")
    if not user:
        path.unlink(missing_ok=True)
        raise CryptoError("No se pudo determinar el usuario de Windows")

    principal = f"{domain}\\{user}" if domain else user
    try:
        subprocess.run(
            [
                "icacls", str(path),
                "/inheritance:r",              # quitar herencia
                "/grant:r", f"{principal}:F",  # solo el usuario actual: Full
            ],
            check=True, capture_output=True,
        )
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        path.unlink(missing_ok=True)
        raise CryptoError(
            "No se pudieron restringir los permisos del fichero de la CA"
        ) from exc


"""
6. Cadena / raíz de confianza -> _check_pinned_ca
    La huella SHA-256 de la CA recibida debe ser la fijada de antemano
    (pinning). Sin esto, quien controle la base de datos podría sustituir la
    CA por la suya y todos sus certificados falsos pasarían el resto de
    comprobaciones. 
1. Firma de la CA -> verify_directly_issued_by (librería: emisor + firma).
    No comprueba nada más, de ahí las demás comprobaciones.
7. La CA es una CA -> _verify_ca_cert (ca=True, key_cert_sign, vigente).
2. ID del certificado -> _check_serial
    Serie positiva y de <= 159 bits (RFC 5280, 4.1.2.2). El builder ya lo
    exige al emitir, pero un certificado leído de la BD no ha pasado por él.
    Es también la clave para la revocación.
7. No es una CA -> BasicConstraints ca=False (un usuario no emite certs).
3. Validez -> not_valid_before_utc <= ahora <= not_valid_after_utc.
7. Usos de la clave -> _check_usage
    KeyUsage EXACTAMENTE el del uso (sign: solo digital_signature; enc: solo
    key_encipherment). Una clave no puede reutilizarse para otro fin.
5. Identidad CN = SAN = usuario esperado -> _check_identity
    Verificar la firma no verifica quién es el titular: sin esto, un usuario podría presentar su certificado válido
    como si fuera de otro. Un único CN y un único SAN (URI picbox:user:<nombre>)
    deben coincidir con el usuario que pedimos.
4. Revocación:
"""