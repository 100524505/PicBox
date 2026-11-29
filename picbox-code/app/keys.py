"""Gestión de claves.
Une las funciones de crypto/ para derivar la KEK y para proteger claves con ella. 
Al generar una clave para cada imagen, se cifra con la KEK del usuario y se guarda en la DB.
No se comparten las colecciones, solo archivos individuales (cada uno con su propia clave).

"""

from ..crypto import aead, kdf


def derive_kek(password: bytes, salt_kek: bytes) -> bytes:
    """Deriva la KEK (clave de cifrado de claves) a partir de la contraseña."""
    return kdf.derive_key(password, salt_kek)


def wrap_key(kek: bytes, key: bytes, aad: bytes) -> bytes:
    """Protege una clave cifrándola con la KEK (AES-GCM)."""
    return aead.encrypt(kek, key, aad)


def unwrap_key(kek: bytes, blob: bytes, aad: bytes) -> bytes:
    """Recupera una clave protegida. Lanza DecryptionError si algo falla."""
    return aead.decrypt(kek, blob, aad)


# AAD: ligan cada cifrado a su propósito y a su dueño. Prefijos distintos
# impiden usar un blob en un sitio que no le corresponde.
def aad_sign_key(user_id: str) -> bytes:
    return b"picbox:signkey:v1|" + user_id.encode("utf-8")

def aad_file_key(owner_id: str, image_id: str) -> bytes:
    return b"picbox:filekey:v1|" + f"{owner_id}|{image_id}".encode("utf-8")

def aad_image(owner_id: str, image_id: str) -> bytes:
    return b"picbox:image:v1|" + f"{owner_id}|{image_id}".encode("utf-8")

def aad_image_name(owner_id: str, image_id: str) -> bytes:
    return b"picbox:filename:v1|" + f"{owner_id}|{image_id}".encode("utf-8")

def aad_collection_name(owner_id: str, collection_id: str) -> bytes:
    return b"picbox:collection_name:v1|" + f"{owner_id}|{collection_id}".encode("utf-8")

def aad_enc_key(user_id: str) -> bytes:
    return b"picbox:enckey:v1|" + user_id.encode("utf-8")

def aad_export_key(sender_id: str, export_id: str, image_id: str) -> bytes:
    return b"picbox:exportkey:v1|" + f"{sender_id}|{export_id}|{image_id}".encode("utf-8")
