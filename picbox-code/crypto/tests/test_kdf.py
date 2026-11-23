import time

import pytest

from crypto.kdf import SALT_LENGTH, ARGON2_LENGTH, gen_salt, derive_key, verify_key

PASSWORD = "ContraseñaDePrueba1!".encode("utf-8")


# ---------- Pruebas positivas ----------

def test_gen_salt_length_and_uniqueness():
    s1, s2 = gen_salt(), gen_salt()
    assert len(s1) == SALT_LENGTH
    assert s1 != s2


def test_derive_key_length():
    assert len(derive_key(PASSWORD, gen_salt())) == ARGON2_LENGTH


def test_derive_key_is_deterministic():
    salt = gen_salt()
    assert derive_key(PASSWORD, salt) == derive_key(PASSWORD, salt)


def test_verify_correct_password():
    salt = gen_salt()
    stored = derive_key(PASSWORD, salt)
    assert verify_key(PASSWORD, salt, stored) is True


# ---------- Pruebas negativas ----------

def test_different_salt_gives_different_key():
    assert derive_key(PASSWORD, gen_salt()) != derive_key(PASSWORD, gen_salt())


def test_verify_wrong_password():
    salt = gen_salt()
    stored = derive_key(PASSWORD, salt)
    assert verify_key(b"otra-contrasena", salt, stored) is False


def test_verify_wrong_salt():
    stored = derive_key(PASSWORD, gen_salt())
    assert verify_key(PASSWORD, gen_salt(), stored) is False


def test_verify_tampered_stored_value():
    salt = gen_salt()
    stored = bytearray(derive_key(PASSWORD, salt))
    stored[0] ^= 0x01  # cambiamos un solo bit
    assert verify_key(PASSWORD, salt, bytes(stored)) is False


@pytest.mark.parametrize("bad_salt", [b"", b"corta", b"x" * 17, "no-son-bytes"])
def test_invalid_salt_rejected(bad_salt):
    with pytest.raises(ValueError):
        derive_key(PASSWORD, bad_salt)


@pytest.mark.parametrize("bad_pw", [b"", "texto-no-bytes", None])
def test_invalid_password_rejected(bad_pw):
    with pytest.raises(ValueError):
        derive_key(bad_pw, gen_salt())


# ---------- Medida para la memoria ----------

def test_report_derivation_time(capsys):
    salt = gen_salt()
    t0 = time.perf_counter()
    derive_key(PASSWORD, salt)
    elapsed = time.perf_counter() - t0
    with capsys.disabled():
        print(f"\n[KDF] Argon2id tarda {elapsed * 1000:.0f} ms por derivación")