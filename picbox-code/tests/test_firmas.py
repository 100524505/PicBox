import pytest
from picbox.crypto import firmas
from picbox.crypto.exceptions import CryptoError

MSG = b"imagen cifrada"
CTX = "img|user-1|image-1"


def test_firmar_y_verificar():
    priv, pub = firmas.generar_claves()
    firma = firmas.firmar_mensaje(priv, MSG, CTX)
    resultado = firmas.verify(pub, MSG, firma, CTX)
    assert resultado is True, "Una firma válida debe verificarse correctamente"


def test_longitudes():
    priv, pub = firmas.generar_claves()
    firma = firmas.firmar_mensaje(priv, MSG, CTX)
    assert len(priv) == 32, "La clave privada Ed25519 debe medir 32 bytes"
    assert len(pub) == 32, "La clave pública Ed25519 debe medir 32 bytes"
    assert len(firma) == 64, "La firma Ed25519 debe medir 64 bytes"


def test_mensaje_modificado_se_rechaza():
    priv, pub = firmas.generar_claves()
    firma = firmas.firmar_mensaje(priv, MSG, CTX)
    resultado = firmas.verify(pub, MSG + b"x", firma, CTX)
    assert resultado is False, "La verificación debe fallar si el mensaje se modifica"


def test_firma_modificada_se_rechaza():
    priv, pub = firmas.generar_claves()
    firma = bytearray(firmas.firmar_mensaje(priv, MSG, CTX))
    firma[0] ^= 1
    resultado = firmas.verify(pub, MSG, bytes(firma), CTX)
    assert resultado is False, "La verificación debe fallar si la firma se altera"


def test_otra_clave_publica_se_rechaza():
    priv, _ = firmas.generar_claves()
    _, otra_pub = firmas.generar_claves()
    firma = firmas.firmar_mensaje(priv, MSG, CTX)
    resultado = firmas.verify(otra_pub, MSG, firma, CTX)
    assert resultado is False, "La firma debe rechazarse con una clave pública distinta"


def test_otro_contexto_se_rechaza():
    priv, pub = firmas.generar_claves()
    firma = firmas.firmar_mensaje(priv, MSG, CTX)
    resultado = firmas.verify(pub, MSG, firma, "img|user-1|image-2")
    assert resultado is False, "La firma debe rechazarse si cambia el contexto"


def test_clave_privada_invalida():
    with pytest.raises(CryptoError):
        firmas.firmar_mensaje(b"corta", MSG, CTX)


def test_clave_publica_invalida():
    with pytest.raises(CryptoError):
        firmas.verify(b"corta", MSG, b"x" * 64, CTX)