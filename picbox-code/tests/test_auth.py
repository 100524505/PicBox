import pytest
from app import auth
from app.exceptions import InvalidUsernameError, WeakPasswordError


def test_username_se_normaliza():
    normalizado = auth._check_username("  User_01 ")
    assert normalizado == "user_01", "El nombre de usuario debe limpiarse de espacios y pasar a minúsculas"


def test_username_invalido():
    invalidos = [
        "", "  ", "ab", "a" * 33, "user maria", "user;drop", "user\nroot",
        "úser", None, 123,
    ]
    for name in invalidos:
        with pytest.raises(InvalidUsernameError):
            auth._check_username(name)


def test_password_valida():
    auth._check_password("una-frase-larga-123", "user")  # no lanza nada


def test_limites_de_longitud_de_password():
    auth._check_password("x" * auth.MIN_PASSWORD_LENGTH, "user")
    auth._check_password("x" * auth.MAX_PASSWORD_LENGTH, "user")
    with pytest.raises(WeakPasswordError):
        auth._check_password("x" * (auth.MIN_PASSWORD_LENGTH - 1), "user")
    with pytest.raises(WeakPasswordError):
        auth._check_password("x" * (auth.MAX_PASSWORD_LENGTH + 1), "user")


def test_password_no_es_texto():
    for password in [None, 123456789012345678]:
        with pytest.raises(WeakPasswordError):
            auth._check_password(password, "user")


def test_password_con_el_nombre_de_usuario():
    with pytest.raises(WeakPasswordError):
        auth._check_password("clave-secreta-USER-123", "user")