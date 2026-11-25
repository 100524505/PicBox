import pytest
from crypto import kdf

PASSWORD = b"password-prueba"


def test_misma_password_y_salt_dan_misma_clave():
    salt = kdf.gen_salt()
    assert kdf.derive_key(PASSWORD, salt) == kdf.derive_key(PASSWORD, salt)


def test_clave_derivada_de_32_bytes():
    assert len(kdf.derive_key(PASSWORD, kdf.gen_salt())) == 32


def test_otra_salt_da_otra_clave():
    k1 = kdf.derive_key(PASSWORD, kdf.gen_salt())
    k2 = kdf.derive_key(PASSWORD, kdf.gen_salt())
    assert k1 != k2


def test_salts_distintas_y_de_16_bytes():
    s1, s2 = kdf.gen_salt(), kdf.gen_salt()
    assert s1 != s2
    assert len(s1) == 16


def test_verify_con_password_correcta():
    salt = kdf.gen_salt()
    guardado = kdf.derive_key(PASSWORD, salt)
    assert kdf.verify_key(PASSWORD, salt, guardado) is True


def test_verify_con_password_incorrecta():
    salt = kdf.gen_salt()
    guardado = kdf.derive_key(PASSWORD, salt)
    assert kdf.verify_key(b"otra-password", salt, guardado) is False


@pytest.mark.parametrize("password", [b"", "texto", None])
def test_password_invalida(password):
    with pytest.raises(ValueError):
        kdf.derive_key(password, kdf.gen_salt())


@pytest.mark.parametrize("salt", [b"corta", "texto", None])
def test_salt_invalida(salt):
    with pytest.raises(ValueError):
        kdf.derive_key(PASSWORD, salt)