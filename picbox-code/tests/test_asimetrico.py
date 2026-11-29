import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from picbox.crypto import asimetrico
from picbox.crypto.exceptions import CryptoError

CLAVE = b"k" * 32  # una clave de 32 bytes, como la clave de exportación


def _publica_der(private_key):
    return private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def test_cifrar_y_descifrar_una_clave():
    priv, pub = asimetrico.generar_claves()
    blob = asimetrico.cifrar_clave(pub, CLAVE)
    assert asimetrico.descifrar_clave(priv, blob) == CLAVE, "La clave descifrada debe coincidir con la original"


def test_dos_cifrados_de_la_misma_clave_son_distintos():
    _, pub = asimetrico.generar_claves()
    blob1 = asimetrico.cifrar_clave(pub, CLAVE)
    blob2 = asimetrico.cifrar_clave(pub, CLAVE)
    assert blob1 != blob2, "OAEP añade aleatoriedad: dos cifrados de lo mismo deben ser distintos"


def test_clave_privada_de_otro_usuario_se_rechaza():
    _, pub = asimetrico.generar_claves()
    otra_priv, _ = asimetrico.generar_claves()
    blob = asimetrico.cifrar_clave(pub, CLAVE)
    with pytest.raises(CryptoError):
        asimetrico.descifrar_clave(otra_priv, blob)


def test_dato_cifrado_modificado_se_rechaza():
    priv, pub = asimetrico.generar_claves()
    blob = bytearray(asimetrico.cifrar_clave(pub, CLAVE))
    blob[0] ^= 1
    with pytest.raises(CryptoError):
        asimetrico.descifrar_clave(priv, bytes(blob))


def test_clave_rsa_demasiado_pequena_se_rechaza():
    pequena = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    with pytest.raises(CryptoError):
        asimetrico.cifrar_clave(_publica_der(pequena), CLAVE)


def test_clave_que_no_es_rsa_se_rechaza():
    ed = ed25519.Ed25519PrivateKey.generate()
    with pytest.raises(CryptoError):
        asimetrico.cifrar_clave(_publica_der(ed), CLAVE)


def test_clave_publica_con_formato_invalido():
    with pytest.raises(CryptoError):
        asimetrico.cifrar_clave(b"esto no es una clave", CLAVE)


def test_clave_a_cifrar_vacia_o_no_bytes():
    _, pub = asimetrico.generar_claves()
    for invalida in (b"", "texto", None):
        with pytest.raises(CryptoError):
            asimetrico.cifrar_clave(pub, invalida)


def test_clave_demasiado_grande_para_oaep():
    _, pub = asimetrico.generar_claves()
    with pytest.raises(CryptoError):
        asimetrico.cifrar_clave(pub, b"k" * 300)