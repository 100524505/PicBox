"""
Colecciones de imágenes cifradas. Se pueden exportar cifradas con una contraseña de exportación o dirigidas a un usuario registrado en el 
sistema (no requiere una contraseña adicional, descifra con su Kpriv)

El manifiesto es un diccionario con la información de una colección de imágenes en un momento (snapshot) que Se crea y firma cuando se va a 
exportar una imagen de manera que el receptor pueda comprobar la autenticidad (si se firmase cada imagen indiv, repetirlas o borrar una no sería detectable)
"""
import base64
import hashlib
import json
import os
import re
import time
import uuid
import zipfile
import logging
from pathlib import Path

from ..crypto import aead, firmas, kdf, pki, asimetrico
from . import db, keys
from ..config import CA_CERT_PATH, CA_CRL_PATH, PICBOX_CA_FINGERPRINT
from .exceptions import (
    CollectionNotFoundError,
    CollectionExistsError,
    ConfigError,
    ImageNotFoundError,
    ManifestError,
    WeakPasswordError,
)
from ..crypto.exceptions import CryptoError

# Constantes
PROJECT_ROOT = Path(__file__).resolve().parent.parent
STORAGE_DIR = PROJECT_ROOT / "data" / "images"

MAX_IMAGE_BYTES = 20 * 1024 * 1024  # 20 MiB por imagen, evita ataques DoS por subida de archivos enormes
COLLECTION_NAME_MAX_LENGTH = 64
FILENAME_MAX_LENGTH = 255
EXPORT_PASSWORD_MIN_LENGTH = 12
MAX_EXPORT_IMAGES = 1000

MANIFEST_VERSION = 1
SUPPORTED_MANIFEST_VERSIONS = {1} # en caso de añadir más versiones, las antiguas siguen siendo soportadas
MANIFEST_NAME = "manifest.json"
SIGNATURE_NAME = "manifest.sig"

_IMAGE_TYPES = (
    (b"\x89PNG\r\n\x1a\n", {".png"}),
    (b"\xff\xd8\xff", {".jpg", ".jpeg"}),
    (b"GIF87a", {".gif"}),
    (b"GIF89a", {".gif"}),
)

log = logging.getLogger(__name__)

# métodos internos (privados)
def _b64(data: bytes) -> str:
    """Base64 para meter bytes en JSON sin perder información."""
    return base64.b64encode(data).decode("ascii")

def _unb64(text: str) -> bytes:
    """Inverso de _b64. Lanza ManifestError si no es base64 válido."""
    try:
        return base64.b64decode(text, validate=True)
    except (ValueError, TypeError) as exc:
        raise ManifestError("Manifiesto con datos mal codificados") from exc


def _canonical_json(obj: dict) -> bytes:
    """Serialización uniforme: ordena las claves alfabéticamente y elimina los espacios innecesarios
    Evita que dos exportaciones del mismo manifiesto generen bytes y firmas distintos
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _clean_text(value: str, max_length: int, what: str) -> str:
    """Valida un nombre de colección o fichero y lo devuelve sin espacios."""
    if not isinstance(value, str):
        raise ValueError(f"{what} debe ser texto")
    value = value.strip()
    if not 1 <= len(value) <= max_length:
        raise ValueError(f"{what} debe tener entre 1 y {max_length} caracteres")
    return value


def _check_uuid(value: str) -> None:
    """Comprueba uuid"""
    try:
        valid = str(uuid.UUID(value)) == value
    except (ValueError, AttributeError, TypeError):
        valid = False
    if not valid:
        raise ManifestError("El paquete no es válido")

def _check_export_password(password: str) -> bytes:
    """Valida la contraseña de exportación y la devuelve en bytes."""
    if not isinstance(password, str) or len(password) < EXPORT_PASSWORD_MIN_LENGTH:
        raise WeakPasswordError(
            f"La contraseña de exportación debe tener al menos {EXPORT_PASSWORD_MIN_LENGTH} caracteres"
        )
    return password.encode("utf-8")

def _pinned_fingerprint() -> str:
    """Devuelve la huella de la CA o falla con un error de configuración"""
    fingerprint = (
        PICBOX_CA_FINGERPRINT.strip().lower()
        if isinstance(PICBOX_CA_FINGERPRINT, str) else ""
    )
    if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise ConfigError(
            "Configura PICBOX_CA_FINGERPRINT"
        )
    return fingerprint

def _verify_sender_cert(sign_cert_pem: bytes, expected_username: str) -> bytes:
    """ verifica el certificado del remitente contra la CA pinneada y devuelve su clave pública para verificar el manifiesto
    """
    try:
        ca_pem = CA_CERT_PATH.read_bytes()
        crl_pem = CA_CRL_PATH.read_bytes()
        cert = pki.verify_user_cert(
            sign_cert_pem, ca_pem, crl_pem,
            pki.USAGE_SIGN, expected_username, _pinned_fingerprint(),
        )
        return pki.extract_ed25519_public_key(cert)
    except (CryptoError, OSError):
        raise ManifestError("Paquete de exportación no válido") from None

def _verify_recipient_cert(enc_cert_pem: bytes, expected_username: str) -> bytes:
    """Verifica el certificado de cifrado del destinatario y devuelve su clave pública RSA"""
    try:
        ca_pem = CA_CERT_PATH.read_bytes()
        crl_pem = CA_CRL_PATH.read_bytes()
        cert = pki.verify_user_cert(
            enc_cert_pem, ca_pem, crl_pem,
            pki.USAGE_ENC, expected_username, _pinned_fingerprint(),
        )
        return pki.extract_rsa_public_key_der(cert)
    except (CryptoError, OSError):
        raise ManifestError("Destinatario no válido") from None

def _check_image_type(filename: str, data: bytes) -> None:
    """Solo se admiten PNG, JPEG, GIF y WebP: se mira el contenido, no solo la extensión para evitar que un usuario cifre algo no esperado"""
    ext = Path(filename).suffix.lower()
    for magic, extensions in _IMAGE_TYPES:
        if data.startswith(magic):
            valid = ext in extensions
            break
    else:
        valid = data[:4] == b"RIFF" and data[8:12] == b"WEBP" and ext == ".webp"
    if not valid:
        raise ValueError("Solo se admiten imágenes PNG, JPEG, GIF o WebP")

# sistema de ficheros
def _file_path(stored_path: str) -> Path:
    path = (STORAGE_DIR / stored_path).resolve()
    if path.parent != STORAGE_DIR.resolve():
        raise ValueError("Ruta de almacenamiento no válida")
    return path

def _write_file(stored_path: str, data: bytes) -> None:
    """No sobrescribe un fichero"""
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    with open(_file_path(stored_path), "xb") as file:
        file.write(data)

def _read_file(stored_path: str) -> bytes:
    try:
        return _file_path(stored_path).read_bytes()
    except FileNotFoundError:
        raise ImageNotFoundError(
            "No se encuentra el archivo cifrado de la imagen"
        ) from None

def _remove_file(stored_path: str) -> None:
    _file_path(stored_path).unlink(missing_ok=True)

#validaciones para operaciones de colección
def _get_collection(session, collection_id: str):
    """Comprueba que la colección existe y pertenece al usuario de la sesión."""
    collection = db.get_collection(collection_id, session.user_id)
    if collection is None:
        raise CollectionNotFoundError("La colección no existe")
    return collection

def _decrypt_collection_name(session, collection_id: str, name_enc: bytes) -> str:
    """Descifra el nombre de una colección con la KEK de la sesión."""
    return aead.decrypt(
        session.kek,
        bytes(name_enc),
        keys.aad_collection_name(session.user_id, collection_id),
    ).decode("utf-8")

def _unwrap_file_key(session, row) -> bytes:
    """Recupera la file_key de una imagen con la KEK de la sesión.
    """
    return keys.unwrap_key(
        session.kek,
        row["wrapped_file_key"],
        keys.aad_file_key(session.user_id, row["id"]),
    )

# CRUD colecciones
def create_collection(session, name: str) -> str:
    """Crea una colección y devuelve su id."""
    name = _clean_text(name, COLLECTION_NAME_MAX_LENGTH, "El nombre de la colección")
    for coll in list_collections(session):
        if coll["name"] == name:
            raise CollectionExistsError("Ya existe una colección con ese nombre")
    collection_id = str(uuid.uuid4())
    name_enc = aead.encrypt(
        session.kek,
        name.encode("utf-8"),
        keys.aad_collection_name(session.user_id, collection_id),
    )
    db.create_collection(collection_id, session.user_id, name_enc, time.time())
    return collection_id

def list_collections(session) -> list[dict]:
    """Lista colecciones del usuario con su número de imágenes."""
    result = []
    for row in db.list_collections_by_owner(session.user_id):
        try:
            name = _decrypt_collection_name(session, row["id"], row["name_enc"])
        except Exception:
            name = "<no descifrable>"
        images = db.list_images_by_collection(row["id"])
        result.append({
            "id": row["id"],
            "name": name,
            "created_at": row["created_at"],
            "n_images": len(images),
        })
    return result

def delete_collection(session, collection_id: str) -> None:
    """Borra la colección, imágenes y archivos cifrados
    Elimina lo que está en las rutas que devuelve la BD
    """
    _get_collection(session, collection_id)
    for stored_path in db.delete_collection(collection_id, session.user_id):
        _remove_file(stored_path)

#CRUD imágenes
def add_image(session, collection_id: str, filename: str,
              image_bytes: bytes) -> str:
    """Cifra, guarda una imagen en una colección y devuelve el id.
    """
    filename = _clean_text(filename, FILENAME_MAX_LENGTH, "El nombre del archivo")
    if not isinstance(image_bytes, bytes) or not 0 < len(image_bytes) <= MAX_IMAGE_BYTES:
        raise ValueError(
            f"La imagen debe ser bytes y pesar como máximo {MAX_IMAGE_BYTES} bytes"
        )
    _check_image_type(filename, image_bytes)
    _get_collection(session, collection_id)

    owner_id = session.user_id
    image_id = str(uuid.uuid4())
    file_key = aead.gen_key()  # una clave nueva por imagen

    # AAD distintos para contenido y nombre: aunque compartan file_key,
    # el ciphertext de uno no se puede usar como ciphertext del otro.
    ciphertext = aead.encrypt(
        file_key, image_bytes,
        keys.aad_image(owner_id, image_id),
    )
    encrypted_filename = aead.encrypt(
        file_key, filename.encode("utf-8"),
        keys.aad_image_name(owner_id, image_id),
    )
    wrapped_file_key = keys.wrap_key(
        session.kek, file_key,
        keys.aad_file_key(owner_id, image_id),
    )

    # Si insertar la fila falla se borra el archivo para no dejar archivos "no registrados" en disco.
    stored_path = f"{image_id}.enc"
    _write_file(stored_path, ciphertext)
    try:
        db.insert_image(
            image_id, collection_id, owner_id, encrypted_filename,
            len(image_bytes),
            hashlib.sha256(ciphertext).hexdigest(),
            wrapped_file_key, stored_path, time.time(),
        )
    except Exception:
        _remove_file(stored_path)
        raise
    log.info("Imagen añadida: id=%s, nombre=%s, tamaño=%d B", image_id, filename, len(image_bytes))
    return image_id


def list_images(session, collection_id: str) -> list[dict]:
    """Genera una lista delas imágenes de una colección con su nombre descifrado
    Si una falla, esa se muestra como corrupta y se sigue añadiendo a la lista las demás
    """
    _get_collection(session, collection_id)
    images = []
    for row in db.list_images_by_collection(collection_id):
        try:
            file_key = _unwrap_file_key(session, row)
            filename = aead.decrypt(
                file_key, row["filename_enc"],
                keys.aad_image_name(session.user_id, row["id"]),
            ).decode("utf-8")
        except Exception:
            filename = "<no descifrable>"
        images.append({
            "id": row["id"],
            "filename": filename,
            "size_bytes": row["size_bytes"],
            "created_at": row["created_at"],
        })
    return images

def read_image(session, image_id: str) -> tuple[str, bytes]:
    """Descifra una imagen. Devuelve (nombre, bytes) si todo va bien
    Verifica el hash antes de descifrar y si ha sido alterado falla. 
    """
    row = db.get_image(image_id, session.user_id)
    if row is None:
        raise ImageNotFoundError("La imagen no existe")

    ciphertext = _read_file(row["stored_path"])

    # integridad del fichero antes de tocar claves
    if hashlib.sha256(ciphertext).hexdigest() != row["sha256_ciphertext"]:
        raise ManifestError(
            "El fichero cifrado no coincide con el sha256 almacenado"
        )

    file_key = _unwrap_file_key(session, row)
    image_bytes = aead.decrypt(
        file_key, ciphertext,
        keys.aad_image(session.user_id, image_id),
    )
    filename = aead.decrypt(
        file_key, row["filename_enc"],
        keys.aad_image_name(session.user_id, image_id),
    ).decode("utf-8")
    return filename, image_bytes


def delete_image(session, image_id: str) -> None:
    """Borra la imagen y su archivo cifrado"""
    stored_path = db.delete_image(image_id, session.user_id)
    if stored_path is None:
        raise ImageNotFoundError("La imagen no existe")
    _remove_file(stored_path)


# Manifiesto y exportación
def build_manifest(session, collection_id: str, export_key: bytes,
                   kdf_salt: bytes | None = None,
                   recipient_username: str | None = None,
                   wrapped_export_key: bytes | None = None,
                   image_ids: list[str] | None = None) -> dict:
    """Construye el manifiesto de una colección (o subconjunto de imágenes que se quiere compartir)
    El manifiesto refleja el estado real de los ficheros cifrados en disco, no lo que haya en la BD
    Permite dos modos de exportación:
    - Modo contraseña: kdf_salt != None y recipient_username = None
    - Modo dirigido:  kdf_salt = None, recipient_username y wrapped_export_key != None.
    """
    collection = _get_collection(session, collection_id)
    rows = db.list_images_by_collection(collection_id)

    #check que se llame a la funcion con un solo modo de exportación
    password_mode = kdf_salt is not None
    directed_mode = (
        recipient_username is not None
        and wrapped_export_key is not None
    )
    if password_mode == directed_mode:
        raise ValueError("Configuración de exportación no válida")
    if (recipient_username is None) != (wrapped_export_key is None):
        raise ValueError("Configuración de exportación no válida")

    if image_ids is not None:
        wanted = set(image_ids)
        rows = [row for row in rows if row["id"] in wanted]
        if len(rows) != len(wanted):
            raise ImageNotFoundError("Alguna imagen no pertenece a la colección")

    if not rows:
        raise ManifestError("No hay imágenes que exportar")
    if len(rows) > MAX_EXPORT_IMAGES:
        raise ManifestError(
            f"No se pueden exportar más de {MAX_EXPORT_IMAGES} imágenes a la vez"
        )

    export_id = str(uuid.uuid4())
    entries = []
    for row in rows:
        ciphertext = _read_file(row["stored_path"])
        file_key = _unwrap_file_key(session, row)

        # En vez de encriptar los archivos usando la file KEK del usuario que envía, se usa una clave de exportación
        # si no, el receptor tendría la contraseña de todas las imágenes del remitente 
        export_wrapped_key = keys.wrap_key(
            export_key, file_key,
            keys.aad_export_key(session.user_id, export_id, row["id"]),
        )
        entries.append({
            "id": row["id"],
            "sha256": hashlib.sha256(ciphertext).hexdigest(),
            "size": len(ciphertext),
            "encrypted_filename": _b64(row["filename_enc"]),
            "wrapped_file_key": _b64(export_wrapped_key),
        })
    collection_name = _decrypt_collection_name(session, collection["id"], collection["name_enc"])
    manifest = {
        "version": MANIFEST_VERSION,
        "export_id": export_id,
        "sender_id": session.user_id,
        "sender_username": session.username,
        "collection_id": collection["id"],   # informativo, no se reutiliza al importar
        "collection_name": collection_name,
        "created_at": time.time(),
        "images": entries,
    }

    if kdf_salt is not None:
        manifest["kdf_salt"] = _b64(kdf_salt)
    if recipient_username is not None:
        manifest["recipient_username"] = recipient_username
        manifest["wrapped_export_key"] = _b64(wrapped_export_key)

    return manifest



def _manifest_context(sender_id: str, export_id: str) -> str:
    """Liga la firma a la exportación concreta, no solo al remitente
    La firma de una exportación no vale para otra aunque el contenido coincida
    """
    return (f"manifest:{sender_id}:{export_id}")


def sign_manifest(session, manifest: dict) -> tuple[bytes, bytes]:
    """Serializa canónicamente y firma. Devuelve (bytes_canónicos, firma)
    """
    manifest_bytes = _canonical_json(manifest)
    signature = firmas.firmar_mensaje(
        session.sign_private_key,
        manifest_bytes,
        _manifest_context(session.user_id, manifest["export_id"]),
    )
    return manifest_bytes, signature


def verify_manifest(public_key: bytes, manifest_bytes: bytes,
                    signature: bytes, context: str) -> None:
    """ Verifica la firma y lanza ManifestError si no es válida """
    if not firmas.verify(public_key, manifest_bytes, signature, context):
        raise ManifestError("El paquete no es válido")


def _parse_manifest(manifest_bytes: bytes) -> dict:
    """ Valida la estructura del manifiesto """
    try:
        manifest = json.loads(manifest_bytes)
    except ValueError as exc:
        raise ManifestError("Manifiesto ilegible") from exc

    if not isinstance(manifest, dict) or manifest.get("version") not in SUPPORTED_MANIFEST_VERSIONS:
        raise ManifestError("Versión de manifiesto no soportada")

    for field in ("export_id", "sender_id", "sender_username",
                  "collection_name"):
        if not isinstance(manifest.get(field), str):
            raise ManifestError(f"Manifiesto sin el campo '{field}'") # la seguridad reside en la firma, no en la oscuridad sobre los campos

    _check_uuid(manifest["export_id"])

    has_password = "kdf_salt" in manifest
    has_recipient = "recipient_username" in manifest
    has_wrapped_key = "wrapped_export_key" in manifest
    has_directed = has_recipient and has_wrapped_key
    if (has_password == has_directed) or (has_recipient != has_wrapped_key) or (has_password and (has_recipient or has_wrapped_key)):
        # No acepta dos modos a la vez, ningún modo, ni 'medias' configuraciones
        raise ManifestError("Configuración de manifiesto no válida.")

    if has_password:
        if len(_unb64(manifest["kdf_salt"])) != kdf.SALT_LENGTH:
            raise ManifestError("Salt del manifiesto no válida")
        
    if has_directed:
        if not isinstance(manifest["recipient_username"], str):
            raise ManifestError("Destinatario no válido")
        _unb64(manifest["wrapped_export_key"])    

    images = manifest.get("images")
    if not isinstance(images, list) or not 1 <= len(images) <= MAX_EXPORT_IMAGES:
        raise ManifestError("Lista de imágenes no válida")

    # comprobamos que no hay imágenes repetidas y que cada entrada tiene los campos correctos
    seen: set[str] = set()
    for entry in images:
        if not isinstance(entry, dict):
            raise ManifestError("Entrada de imagen no válida")
        for field in ("id", "sha256", "encrypted_filename", "wrapped_file_key"):
            if not isinstance(entry.get(field), str):
                raise ManifestError(f"Entrada de imagen sin el campo '{field}'")
        if not isinstance(entry.get("size"), int):
            raise ManifestError("Entrada de imagen sin tamaño")
        _check_uuid(entry["id"])
        if entry["id"] in seen:
            raise ManifestError("Imagen repetida en el manifiesto")
        seen.add(entry["id"])

    return manifest

def export_collection(session, collection_id: str, export_path, password: str | None = None, to_user: str | None = None, image_ids: list[str] | None = None) -> Path:
    """Exporta una colección (o parte de ella) a un paquete .zip firmado 
    permite la exportación con contraseña de cifrado o la exportación dirigida a un usuario registrado
    (que descifra con su propia clave privada lo que han cifrado usando su clave pública)"""
    if (password is None) == (to_user is None):
        raise ValueError("Modo de exportación no válido")

    if to_user is not None:
        # Modo dirigido: export_key aleatoria, envuelta con RSA-OAEP del destinatario.
        to_user = to_user.strip().lower() # el usuario no es case sensitive (ana = AnA)
        recipient = db.get_user(to_user)
        if recipient is None:
            raise ManifestError("Destinatario no válido")
        bob_pub_der = _verify_recipient_cert(bytes(recipient["enc_cert"]), to_user)
        export_key = os.urandom(32)
        wrapped_export_key = asimetrico.cifrar_clave(bob_pub_der, export_key)
        manifest = build_manifest(
            session, collection_id, export_key,
            kdf_salt=None,
            recipient_username=to_user,
            wrapped_export_key=wrapped_export_key,
            image_ids=image_ids,
        )
    else: # modo exportación con contraseña
        password_bytes = _check_export_password(password)
        kdf_salt = kdf.gen_salt()
        export_key = kdf.derive_key(password_bytes, kdf_salt)

        manifest = build_manifest(session, collection_id, export_key, kdf_salt, image_ids=image_ids)
    
    manifest_bytes, signature = sign_manifest(session, manifest)

    export_path = Path(export_path)
    if export_path.exists():
        raise ValueError("El archivo de exportación ya existe")

    try:
        with zipfile.ZipFile(export_path, "x", zipfile.ZIP_STORED) as package:
            package.writestr(MANIFEST_NAME, manifest_bytes)
            package.writestr(SIGNATURE_NAME, signature)
            for entry in manifest["images"]:
                row = db.get_image(entry["id"], session.user_id)
                if row is None:
                    raise ManifestError("Paquete de exportación no válido")
                ciphertext = _read_file(row["stored_path"])
                # Si un .enc cambió entre build_manifest y ahora, abortamos:
                # el manifiesto firmado ya no refleja el estado real.
                if hashlib.sha256(ciphertext).hexdigest() != entry["sha256"]:
                    raise ManifestError("El paquete no es válido")
                package.writestr(f"images/{entry['id']}.enc", ciphertext)
    except Exception:
        export_path.unlink(missing_ok=True)
        raise
    log.info("Colección exportada: id=%s, imágenes=%d, firma=Ed25519",
             collection_id, len(manifest["images"]))
    return export_path


def import_collection(session, package_path, password: str | None = None, new_name: str | None = None) -> str:
    """Importa un paquete como colección nueva del usuario y devuelve su id
    Lee el manifiesto y la firma del ZIP, valida la estructura, la firma y las imágenes y las descifra y
    si algo falla borra toda la colección y lanza ManifestError
    """
    try:
        with zipfile.ZipFile(package_path) as package:
            manifest_bytes = package.read(MANIFEST_NAME)
            signature = package.read(SIGNATURE_NAME)
            manifest = _parse_manifest(manifest_bytes)

            # Clave pública del remitente DESDE LA BD, nunca del paquete.
            # Sin esto, un atacante firmaría con su clave, pondría su Kpub en el paquete y la verificación siempre pasaría.
            sender = db.get_user(manifest["sender_username"])
            if sender is None or sender["id"] != manifest["sender_id"]:
                raise ManifestError("Paquete de exportación no válido")
            sign_pub = _verify_sender_cert(
                bytes(sender["sign_cert"]), manifest["sender_username"]
            )
            verify_manifest(
                sign_pub,
                manifest_bytes, signature,
                _manifest_context(manifest["sender_id"], manifest["export_id"]),
            )
            export_key = _resolve_export_key(session, manifest, password)
            collection_id = _import_images(
                session, package, manifest, export_key, new_name
            )
    except (zipfile.BadZipFile, KeyError) as exc:
        raise ManifestError("Paquete de exportación no válido") from exc
    log.info("Colección importada: id=%s, verificada con Ed25519 + CA", collection_id)
    return collection_id

def _resolve_export_key(session, manifest: dict, password: str | None) -> bytes:
    """Devuelve la export_key según el modo de exportación."""
    if "recipient_username" in manifest:
        # Modo dirigido.
        if manifest["recipient_username"] != session.username:
            raise ManifestError("Receptor no válido para el paquete")
        try:
            return asimetrico.descifrar_clave(session.enc_private_key, _unb64(manifest["wrapped_export_key"]))
        except CryptoError:
            raise ManifestError("Paquete de exportación no válido") from None

    # Modo contraseña.
    if password is None:
        raise ManifestError("Este paquete requiere contraseña")
    password_bytes = _check_export_password(password)
    return kdf.derive_key(password_bytes, _unb64(manifest["kdf_salt"]))


def _import_images(session, package, manifest: dict, export_key: bytes, new_name: str | None) -> str:
    """Descifra las imágenes del paquete y las guarda con las claves del usuario."""
    sender_id = manifest["sender_id"]
    export_id = manifest["export_id"]

    name = new_name if new_name is not None else manifest["collection_name"]
    collection_id = create_collection(session, name)
    try:
        for entry in manifest["images"]:
            image_id = entry["id"]

            # Comprobar tamaño ANTES de leer los bytes del ZIP para no cargar en memoria una imagen de varios GB.
            info = package.getinfo(f"images/{image_id}.enc")
            max_ciphertext = MAX_IMAGE_BYTES + aead.NONCE_LENGTH + aead.TAG_LENGTH
            if info.file_size != entry["size"] or entry["size"] > max_ciphertext:
                raise ManifestError("El paquete no es válido")

            ciphertext = package.read(info)
            if hashlib.sha256(ciphertext).hexdigest() != entry["sha256"]:
                raise ManifestError("El paquete no es válido")

            # unwrap de la file_key con la export_key (AAD del export_id)
            file_key = keys.unwrap_key(
                export_key, _unb64(entry["wrapped_file_key"]),
                keys.aad_export_key(sender_id, export_id, image_id),
            )
            # descifrar con los AAD originales del remitente
            image_bytes = aead.decrypt(
                file_key, ciphertext,
                keys.aad_image(sender_id, image_id),
            )
            filename = aead.decrypt(
                file_key, _unb64(entry["encrypted_filename"]),
                keys.aad_image_name(sender_id, image_id),
            ).decode("utf-8")

            # re-cifrar con las claves del importador
            add_image(session, collection_id, filename, image_bytes)
    except Exception:
        # Rollback: si algo falla a mitad, no dejamos colección a medias.
        delete_collection(session, collection_id)
        raise
    return collection_id