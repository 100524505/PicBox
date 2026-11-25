import pytest
from crypto import firmas
from crypto.exceptions import CryptoError

MSG = b"imagen cifrada"
CTX = "img|user-1|image-1"


def test_firmar_y_verificar():
    priv, pub = firmas.generar_claves()
    firma = firmas.firmar_mensaje(priv, MSG, CTX)
    assert firmas.verify(pub, MSG, firma, CTX) is True


def test_longitudes():
    priv, pub = firmas.generar_claves()
    assert len(priv) == 32 and len(pub) == 32
    assert len(firmas.firmar_mensaje(priv, MSG, CTX)) == 64


def test_mensaje_modificado_se_rechaza():
    priv, pub = firmas.generar_claves()
    firma = firmas.firmar_mensaje(priv, MSG, CTX)
    assert firmas.verify(pub, MSG + b"x", firma, CTX) is False


def test_firma_modificada_se_rechaza():
    priv, pub = firmas.generar_claves()
    firma = bytearray(firmas.firmar_mensaje(priv, MSG, CTX))
    firma[0] ^= 1
    assert firmas.verify(pub, MSG, bytes(firma), CTX) is False


def test_otra_clave_publica_se_rechaza():
    priv, _ = firmas.generar_claves()
    _, otra_pub = firmas.generar_claves()
    firma = firmas.firmar_mensaje(priv, MSG, CTX)
    assert firmas.verify(otra_pub, MSG, firma, CTX) is False


def test_otro_contexto_se_rechaza():
    priv, pub = firmas.generar_claves()
    firma = firmas.firmar_mensaje(priv, MSG, CTX)
    assert firmas.verify(pub, MSG, firma, "img|user-1|image-2") is False


def test_clave_privada_invalida():
    with pytest.raises(CryptoError):
        firmas.firmar_mensaje(b"corta", MSG, CTX)


def test_clave_publica_invalida():
    with pytest.raises(CryptoError):
        firmas.verify(b"corta", MSG, b"x" * 64, CTX)