import pytest
from picbox.crypto import kdf

PASSWORD = b"password-prueba"


def test_misma_password_y_salt_dan_misma_clave():
    salt = kdf.gen_salt()
    k1 = kdf.derive_key(PASSWORD, salt)
    k2 = kdf.derive_key(PASSWORD, salt)
    assert k1 == k2, "Misma contraseña y salt deben dar la misma clave"


def test_clave_derivada_de_32_bytes():
    clave = kdf.derive_key(PASSWORD, kdf.gen_salt())
    assert len(clave) == 32, "La clave derivada debe medir 32 bytes"


def test_otra_salt_da_otra_clave():
    k1 = kdf.derive_key(PASSWORD, kdf.gen_salt())
    k2 = kdf.derive_key(PASSWORD, kdf.gen_salt())
    assert k1 != k2, "Distintas salts deben generar claves diferentes"


def test_salts_distintas_y_de_16_bytes():
    s1, s2 = kdf.gen_salt(), kdf.gen_salt()
    assert s1 != s2, "Dos salts generadas no deben ser iguales"
    assert len(s1) == 16, "La salt debe medir 16 bytes"


def test_verify_con_password_correcta():
    salt = kdf.gen_salt()
    guardado = kdf.derive_key(PASSWORD, salt)
    resultado = kdf.verify_key(PASSWORD, salt, guardado)
    assert resultado is True, "verify_key debe devolver True con la contraseña correcta"


def test_verify_con_password_incorrecta():
    salt = kdf.gen_salt()
    guardado = kdf.derive_key(PASSWORD, salt)
    resultado = kdf.verify_key(b"otra-password", salt, guardado)
    assert resultado is False, "verify_key debe devolver False con una contraseña incorrecta"


def test_password_invalida():
    for password in [b"", "texto", None]:
        with pytest.raises(ValueError):
            kdf.derive_key(password, kdf.gen_salt())


def test_salt_invalida():
    for salt in [b"corta", "texto", None]:
        with pytest.raises(ValueError):
            kdf.derive_key(PASSWORD, salt)