"""PKI de PicBox: CA autofirmada con Ed25519, certificados X.509 de usuario (uno de firma y otro de
cifrado) y lista de certificados revocados (CRL).

La CA emite los certificados al registrar un usuario, y al importar un paquete se verifica el
certificado del remitente contra la CA fijada por su huella y contra la CRL.
"""

#imports
import os
import logging
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
 
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID
 
from . import asimetrico
from .exceptions import CryptoError

# Constantes
CA_KEY_FILENAME = "ca_key.pem" # PEM es extensión para almacenar y compartir claves/certificados
CA_CERT_FILENAME = "ca_cert.pem"
CRL_FILENAME = "crl.pem"
CA_COMMON_NAME = "PicBox Root CA"
ORG_NAME = "PicBox"

CA_VALIDITY_DAYS = 3650 # CA vive más que sus usuarios
USER_VALIDITY_DAYS = 365 
CRL_VALIDITY_DAYS = 30

CLOCK_SKEW = timedelta(minutes=5)   # margen de reloj (tolera ligero desfase)

CA_PASSPHRASE_MIN_LENGTH = 15   # misma longitud mín que la contraseña de usuario

USAGE_SIGN = "sign"         # clave Ed25519 de firma
USAGE_ENC = "enc"           # clave RSA de cifrado

_KEY_USAGE_OFF = dict.fromkeys(
    ["digital_signature", "content_commitment", "key_encipherment",
     "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign",
     "encipher_only", "decipher_only"], False) # plantilla con todos los uses = 0

log = logging.getLogger(__name__)


# helpers
def _require(condicion, mensaje):
    """Lanza CryptoError si la condición introducida es falsa"""
    if not condicion:
        raise CryptoError(mensaje)

def _now():
    """Devuelve el tiempo actual en UTC (con zona horaria)"""
    return datetime.now(timezone.utc)

def _name(common_name):
    """Devuelve un nombre con la entidad que expide el certificado y para qué organización es"""
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG_NAME),
    ])

def _key_usage(**active):
    """KeyUsage con solo los bits indicados activos"""
    return x509.KeyUsage(**{**_KEY_USAGE_OFF, **active})

def _usage_for(usage):
    """llama al método anterior con los usos correspondientes"""
    if usage == USAGE_SIGN:
        return _key_usage(digital_signature=True)
    if usage == USAGE_ENC:
        return _key_usage(key_encipherment=True)
    raise CryptoError(f"Uso de certificado no válido")

def _passphrase(passphrase):
    """valida la passphrase (string de 15 chars o más) de la CA y la devuelve en bytes"""
    _require(isinstance(passphrase, str)
             and len(passphrase) >= CA_PASSPHRASE_MIN_LENGTH,
             f"La passphrase de la CA debe tener al menos "
             f"{CA_PASSPHRASE_MIN_LENGTH} caracteres")
    return passphrase.encode("utf-8")

def _load_ca_key(ca_key_path, passphrase):
    """verifica y devuelve la clave privada de la CA descifrada con los métodos anteriores"""
    try:
        key = serialization.load_pem_private_key(
            Path(ca_key_path).read_bytes(), _passphrase(passphrase))
    except (ValueError, TypeError, OSError) as exc:
        raise CryptoError("No se pudo abrir la clave de la CA") from exc
    _require(isinstance(key, ed25519.Ed25519PrivateKey),
             "La clave de la CA no es Ed25519")
    return key

def _write_private_file(path, data):
    """escribe un fichero que solo el dueño puede leer y escribir 
    cambia para windows (restringir acl con icacls) y posix (fichero con permisos 600)
    """
    #posix
    if sys.platform != "win32":
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f: # write binary
            f.write(data)
        return

    # windows
    path = Path(path)
    user, domain = os.environ.get("USERNAME"), os.environ.get("USERDOMAIN")
    _require(user, "No se pudo determinar el usuario")
    principal = f"{domain}\\{user}" if domain else user
    path.write_bytes(data)
    # hay una pequeña ventana para el atacante hasta que se actualizan los privilegios 
    # pero sin esto el archivo no estaría protegido
    try:
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", #desactiva permisos heredados
            "/grant:r", f"{principal}:F", # concede control total a system, admin y el usuario
            "/grant:r", "*S-1-5-18:F",
            "/grant:r", "*S-1-5-32-544:F"],
            check=True, capture_output=True, text=True)
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        path.unlink(missing_ok=True)
        raise CryptoError("No se pudieron restringir los permisos de la CA") from exc

def _atomic_write(path, data):
    """asegura que la escritura sea atómica escribiendo primero en un temporal
    se usa para las actualizaciones de CRL
    """
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)  # os.replace es atómico
    finally:
        tmp.unlink(missing_ok=True) # eliminar la copia temporal

#CERTIFICADOS
def load_cert(pem):
    """carga un certificado X.509 desde su archivo .pem o lanza CryptoError
    """
    try:
        return x509.load_pem_x509_certificate(pem)
    except (ValueError, TypeError) as exc:
        raise CryptoError("PEM de certificado no válido") from exc

def fingerprint(cert_pem):
    """Devuelve la huella SHA-256 hex del certificado que se guardará como variable de entorno.
    """
    return load_cert(cert_pem).fingerprint(hashes.SHA256()).hex()

def _in_validity(cert, now) -> bool:
    """ comprueba que el certificado está dentro de su periodo de validez
    """
    return cert.not_valid_before_utc <= now <= cert.not_valid_after_utc

# CRL
def load_crl(pem):
    """Carga una CRL desde su archivo .pem o lanza CryptoError"""
    try:
        return x509.load_pem_x509_crl(pem)
    except (ValueError, TypeError) as exc:
        raise CryptoError("CRL no válida") from exc

def _build_crl(ca_key, ca_cert, entradas_revocadas, number):
    """construye y firma la CRL añadiendo las entradas necesarias 
    """
    now = _now()
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now - CLOCK_SKEW)
        .next_update(now + timedelta(days=CRL_VALIDITY_DAYS))
        .add_extension(x509.CRLNumber(number), critical=False)   # RFC 5280: evita hacer rollback a una versión anterior
        .add_extension(                                          
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False) # RFC 5280: SHOULD
    )
    for rc in entradas_revocadas: # añade a la CRL todas las nuevas entraads revocadas
        builder = builder.add_revoked_certificate(rc)
    return builder.sign(ca_key, None).public_bytes(serialization.Encoding.PEM)

def _verify_crl(crl, ca_cert, now=None):
    """comprueba emisor, vigencia (a no ser que now=None, donde se chequea solo no revocado) y firma de la CRL; opcionalmente, su vigencia.
    """
    _require(crl.issuer == ca_cert.subject
             and crl.is_signature_valid(ca_cert.public_key()), "Certificado no válido")
    if now is not None:
        _require(crl.last_update_utc <= now <= crl.next_update_utc, "Certificado no válido")

# inicialización de la CA
def init_ca(ca_dir, passphrase):
    """Crea la CA si no existe (clave privada, certificado y CRL vacía) y devuelve su huella (SHA-256) para registrar en config.py
    """
    ca_dir = Path(ca_dir)
    key_path, cert_path = ca_dir / CA_KEY_FILENAME, ca_dir / CA_CERT_FILENAME
    _require(not key_path.exists() and not cert_path.exists(),
             f"La CA ya existe en {ca_dir}")
    password = _passphrase(passphrase) # valida la contraseña
    ca_dir.mkdir(parents=True, exist_ok=True)

    key = ed25519.Ed25519PrivateKey.generate()
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(CA_COMMON_NAME))
        .issuer_name(_name(CA_COMMON_NAME))     # la CA es autofirmada
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - CLOCK_SKEW)
        .not_valid_after(now + timedelta(days=CA_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True) # path_length=0: la CA solo firma certificados finales
        .add_extension(_key_usage(key_cert_sign=True, crl_sign=True), critical=True) # verifica certificados y CRL
        .sign(key, None)    # Ed25519: algorithm=None (no usa hash separado)
    )
    _write_private_file(key_path, key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password)))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (ca_dir / CRL_FILENAME).write_bytes(_build_crl(key, cert, [], number=1))
    try: 
        fp = cert.fingerprint(hashes.SHA256()).hex() 
        log.info("CA creada: Ed25519, validez=%d días, fingerprint=%s",
             CA_VALIDITY_DAYS, fp)
        return fp
    except:
        raise CryptoError("Error en la inicialización de la CA.")

# emisión de certificados de usuario
def issue_user_cert(ca_key_path, ca_cert_path, username, public_key_raw,
                    usage, passphrase, days=USER_VALIDITY_DAYS):
    """emite un certificado para username firmado por la CA y devuelve su .pem o lanza CryptoError
    """
    _require(isinstance(username, str) and username,
             "username debe ser str no vacío")
    key_usage = _usage_for(usage) # crea el certificado con su función correspondiente y valida que sea uno de los dos esperados
    
    try:
        ca_cert_bytes = Path(ca_cert_path).read_bytes()
    except (OSError, TypeError) as exc:
        raise CryptoError("No se pudo leer el certificado de la CA") from exc
    ca_cert = load_cert(ca_cert_bytes)

    ca_key = _load_ca_key(ca_key_path, passphrase)

    try:
        if usage == USAGE_SIGN:
            public_key = ed25519.Ed25519PublicKey.from_public_bytes(public_key_raw)
        else:
            public_key = serialization.load_der_public_key(public_key_raw)
            _require(isinstance(public_key, rsa.RSAPublicKey) and public_key.key_size >= asimetrico.RSA_KEY_BITS,
                     "La clave de cifrado no es válida") # debe ser RSA
    except UnsupportedAlgorithm as exc:
        raise CryptoError("Algoritmo no soportado por la librería") from exc
    except (ValueError, TypeError) as exc:
        raise CryptoError("Clave pública no válida") from exc

    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(username))
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - CLOCK_SKEW)
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(key_usage, critical=True)
        .sign(ca_key, None)
    )
    log.info("Certificado emitido: subject=%s, usage=%s, algoritmo=%s, validez=%d días",
             username, usage,
             "Ed25519" if usage == USAGE_SIGN else "RSA",
             days)
    return cert.public_bytes(serialization.Encoding.PEM)


# revocación de certificados
def revoke_cert(ca_key_path, ca_cert_path, crl_path, serial_number, passphrase, reason=None):
    """Añade una entrada a la CRL y la firma de nuevo o lanza CryptoError.
    Si el certificado ya estaba en la lista como revocado, no hace nada
    """
    _require(isinstance(serial_number, int) and serial_number > 0,
             "número de serie del certificado no válido")
    ca_key = _load_ca_key(ca_key_path, passphrase)
    try:
        ca_cert_bytes = Path(ca_cert_path).read_bytes()
    except (OSError, TypeError) as exc:
        raise CryptoError("No se pudo leer el certificado de la CA") from exc
    ca_cert = load_cert(ca_cert_bytes)

    try:
        crl_bytes = Path(crl_path).read_bytes()
    except (OSError, TypeError) as exc:
        raise CryptoError("No se pudo leer la CRL") from exc
    crl = load_crl(crl_bytes)
    _verify_crl(crl, ca_cert)  # no se checkea vigencia (la vamos a regenerar)

    if crl.get_revoked_certificate_by_serial_number(serial_number) is not None:
        return

    entry = (x509.RevokedCertificateBuilder()
             .serial_number(serial_number)
             .revocation_date(_now()))
    if reason is not None:
        entry = entry.add_extension(x509.CRLReason(reason), critical=False)

    try:
        crl_number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound as exc:
        raise CryptoError("La CRL no contiene la extensión CRLNumber") from exc

    _require(
        ca_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ) == ca_cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
        "La clave privada de la CA no corresponde con el certificado de la CA",
    )

    number = crl_number + 1
    # Las entradas existentes se reutilizan tal cual
    _atomic_write(crl_path, _build_crl(ca_key, ca_cert, [*crl, entry.build()], number))
    log.info("Certificado revocado: serial=%d, motivo=%s", serial_number, reason)

def renew_crl(ca_key_path, ca_cert_path, crl_path, passphrase):
    """Vuelve a firmar la CRL con las mismas entradas y una nueva fecha de caducidad.
    Sirve para renovarla antes de que caduque, aunque no se haya revocado nada
    """
    ca_key = _load_ca_key(ca_key_path, passphrase)
    try:
        ca_cert = load_cert(Path(ca_cert_path).read_bytes())
        crl = load_crl(Path(crl_path).read_bytes())
    except (OSError, TypeError) as exc:
        raise CryptoError("No se pudo leer la CA o la CRL") from exc
    _verify_crl(crl, ca_cert)  # la CRL actual debe ser la nuestra (aunque haya caducado)
    try:
        number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number + 1
    except x509.ExtensionNotFound as exc:
        raise CryptoError("La CRL no contiene la extensión CRLNumber") from exc
    _atomic_write(crl_path, _build_crl(ca_key, ca_cert, [*crl], number))
    log.info("CRL renovada: número=%d", number)

def is_revoked(crl_pem, serial_number):
    """ devuelve True si el número de serie del certificado está incluido en la CRL
    es una consulta rápida, no checkea la firma o validez de la CRL (se hace en otros métodos)
    """
    return load_crl(crl_pem).get_revoked_certificate_by_serial_number(
        serial_number) is not None


# verificar certificado 
def verify_user_cert(cert_pem, ca_cert_pem, crl_pem, usage,
                     expected_username, pinned_fingerprint):
    """ verifica un certificado de usuario y devuelve el certificado x509
    """
    expected_ku = _usage_for(usage)
    _require(isinstance(expected_username, str) and expected_username,
             "Certificado no válido")
    _require(isinstance(pinned_fingerprint, str) and pinned_fingerprint,
             "Certificado no válido")

    cert, ca_cert, crl = load_cert(cert_pem), load_cert(ca_cert_pem), load_crl(crl_pem)
    now = _now()

    # comprorbar que es la CA de PicBox y que está vigente
    _require(ca_cert.fingerprint(hashes.SHA256()).hex() == pinned_fingerprint.lower(),
             "Certificado no válido")
    _require(_in_validity(ca_cert, now), "Certificado no válido")

    # comprobar CRL firmada por la misma CA y vigente.
    _verify_crl(crl, ca_cert, now)

    # comprobar vigencia y uso del certificado
    try:
        cert.verify_directly_issued_by(ca_cert)
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except (ValueError, TypeError, InvalidSignature, x509.ExtensionNotFound) as exc:
        raise CryptoError("Certificado no válido") from exc
    _require(not is_ca and ku == expected_ku and _in_validity(cert, now),
             "Certificado no válido")

    # comprobar identidad (certificado expedido para expected_user)
    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    _require(len(cns) == 1 and cns[0].value == expected_username,
             "Certificado no válido")

    # comprobar revocación
    _require(crl.get_revoked_certificate_by_serial_number(cert.serial_number) is None,
             "Certificado revocado")
    log.info("Certificado verificado correctamente: subject=%s, usage=%s",
             expected_username, usage)
    return cert


# extracción de claves de un certificado
def extract_ed25519_public_key(cert):
    """extrae la clave pública Ed25519 (32 bytes raw) del certificado
    """
    key = cert.public_key()
    _require(isinstance(key, ed25519.Ed25519PublicKey),
             "El certificado no contiene una clave válida")
    return key.public_bytes_raw()


def extract_rsa_public_key_der(cert):
    """extrae la clave pública RSA (DER SubjectPublicKeyInfo) del certificado
    """
    key = cert.public_key()
    _require(isinstance(key, rsa.RSAPublicKey),
             "El certificado no contiene una clave válida")
    return key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)

