import pytest
from crypto import aead

DATA = b"datos de prueba"
AAD = b"user-1|image-1"


def test_cifrar_y_descifrar():
    key = aead.gen_key()
    blob = aead.encrypt(key, DATA, AAD)
    assert aead.decrypt(key, blob, AAD) == DATA


def test_dos_cifrados_del_mismo_dato_son_distintos():
    key = aead.gen_key()  # el nonce es nuevo cada vez
    assert aead.encrypt(key, DATA, AAD) != aead.encrypt(key, DATA, AAD)


# posiciones: nonce (inicio), ciphertext (medio) y tag (final)
@pytest.mark.parametrize("pos", [0, aead.NONCE_LENGTH, -1])
def test_dato_manipulado_se_rechaza(pos):
    key = aead.gen_key()
    manipulado = bytearray(aead.encrypt(key, DATA, AAD))
    manipulado[pos] ^= 1  # cambia un bit
    with pytest.raises(aead.DecryptionError):
        aead.decrypt(key, bytes(manipulado), AAD)


def test_clave_incorrecta_se_rechaza():
    blob = aead.encrypt(aead.gen_key(), DATA, AAD)
    with pytest.raises(aead.DecryptionError):
        aead.decrypt(aead.gen_key(), blob, AAD)


def test_aad_distinto_se_rechaza():
    key = aead.gen_key()
    blob = aead.encrypt(key, DATA, AAD)
    with pytest.raises(aead.DecryptionError):
        aead.decrypt(key, blob, b"user-1|image-2")


def test_datos_demasiado_cortos():
    with pytest.raises(aead.DecryptionError):
        aead.decrypt(aead.gen_key(), b"corto", AAD)


@pytest.mark.parametrize("key", [b"corta", "texto", None])
def test_clave_invalida(key):
    with pytest.raises(ValueError):
        aead.encrypt(key, DATA, AAD)