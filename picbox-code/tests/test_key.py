########## CAMBIAR ##########

import pytest
from app import keys
from crypto import aead, kdf


def test_derive_kek_es_determinista():
    salt = kdf.gen_salt()
    kek1 = keys.derive_kek(b"pass", salt)
    kek2 = keys.derive_kek(b"pass", salt)
    assert kek1 == kek2, "Misma contraseña y salt deben derivar la misma KEK"


def test_wrap_y_unwrap_key():
    kek, clave = aead.gen_key(), aead.gen_key()
    aad = keys.aad_file_key("user-1", "img-1")
    blob = keys.wrap_key(kek, clave, aad)
    recuperada = keys.unwrap_key(kek, blob, aad)
    assert recuperada == clave, "La clave desenvuelta debe coincidir con la original"


def test_kek_incorrecta_se_rechaza():
    clave = aead.gen_key()
    aad = keys.aad_sign_key("user-1")
    blob = keys.wrap_key(aead.gen_key(), clave, aad)
    with pytest.raises(aead.DecryptionError):
        keys.unwrap_key(aead.gen_key(), blob, aad)


def test_blob_de_otra_imagen_se_rechaza():
    kek, clave = aead.gen_key(), aead.gen_key()
    blob = keys.wrap_key(kek, clave, keys.aad_file_key("user-1", "img-1"))
    with pytest.raises(aead.DecryptionError):
        keys.unwrap_key(kek, blob, keys.aad_file_key("user-1", "img-2"))


def test_blob_de_otro_proposito_se_rechaza():
    kek, clave = aead.gen_key(), aead.gen_key()
    blob = keys.wrap_key(kek, clave, keys.aad_sign_key("user-1"))
    with pytest.raises(aead.DecryptionError):
        keys.unwrap_key(kek, blob, keys.aad_file_key("user-1", "user-1"))