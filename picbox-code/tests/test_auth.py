from contextlib import closing 

import pytest
from picbox.app import auth, db, keys
from picbox.app.exceptions import (AccountLockedError, AuthError, ConfigError,
                            InvalidUsernameError, UserExistsError,
                            WeakPasswordError)
from picbox.crypto import firmas, pki
from picbox.crypto.exceptions import CryptoError

pytestmark = pytest.mark.usefixtures("usar_ca_temporal")  # register necesita una CA
PASSWORD = "frase-muy-larga-2417"

# Crear DB temporal, no toca la real
@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "test.db"  
    db.init_db(path)
    return path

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
    auth._check_password("x" * auth.PASSWORD_MIN_LENGTH, "user")
    auth._check_password("x" * auth.PASSWORD_MAX_LENGTH, "user")
    with pytest.raises(WeakPasswordError):
        auth._check_password("x" * (auth.PASSWORD_MIN_LENGTH - 1), "user")
    with pytest.raises(WeakPasswordError):
        auth._check_password("x" * (auth.PASSWORD_MAX_LENGTH + 1), "user")

def test_password_no_es_texto():
    for password in [None, 123456789012345678]:
        with pytest.raises(WeakPasswordError):
            auth._check_password(password, "user")

def test_password_con_palabra_prohibida():
    prohibidas = [
        "mi-Password-muy-larga-x", "mi-CONTRASEÑA-muy-larga-x",
        "mi-contrasena-muy-larga-x", "clave-admin-muy-larga-x",
        "mi-PicBox-muy-larga-x",
    ]
    for password in prohibidas:
        with pytest.raises(WeakPasswordError, match="contener la palabra"):
            auth._check_password(password, "user")

def test_password_con_secuencia_de_numeros():
    con_secuencia = [
        "frase-larga-segura-1234", "frase-larga-segura-4321",
        "12345-frase-larga-segura", "frase-larga-segura-98765",
    ]
    for password in con_secuencia:
        with pytest.raises(WeakPasswordError, match="secuencias"):
            auth._check_password(password, "user")

def test_password_con_numeros_no_consecutivos_es_valida():
    validas = [
        "frase-larga-segura-1357",   # números no consecutivos
        "frase-larga-123-con-casa",  # solo 3 seguidos
        "frase-12-larga-34-segura",  # separados por letras
        "frase-larga-segura-1243",   # no es una racha continua
    ]
    for password in validas:
        auth._check_password(password, "user")  # no lanza nada

def test_password_secuencia_se_reinicia_con_una_letra():
    assert auth._password_contiene_secuencia("12a34") is False, "Una letra debe cortar la secuencia"
    assert auth._password_contiene_secuencia("1234") is True, "1234 es una secuencia ascendente"
    assert auth._password_contiene_secuencia("9876") is True, "9876 es una secuencia descendente"
    assert auth._password_contiene_secuencia("123") is False, "Con 3 dígitos aún no es secuencia"

USUARIO_LARGO = "maria.garcia.lopez"

def test_password_igual_al_usuario_o_con_numeros():
    iguales = [
        USUARIO_LARGO, "maria.garcia.lopez1", "1maria.garcia.lopez",
        "MARIA.GARCIA.LOPEZ2025", "9maria.garcia.lopez7",
    ]
    for password in iguales:
        with pytest.raises(WeakPasswordError, match="nombre de usuario"):
            auth._check_password(password, USUARIO_LARGO)

def test_password_que_solo_contiene_el_usuario_es_valida():
    validas = ["mi-maria.garcia.lopez-x", "maria.garcia.lopez-segura"]
    for password in validas:
        auth._check_password(password, USUARIO_LARGO)  # no lanza nada

def test_usuario_con_numeros_en_el_nombre():
    with pytest.raises(WeakPasswordError, match="nombre de usuario"):
        auth._check_password("anamaria2000999", "anamaria2000")

def test_register_con_password_prohibida_no_crea_usuario(db_path):
    for password in ["mi-password-larga-segura", "frase-larga-segura-1234"]:
        with pytest.raises(WeakPasswordError):
            auth.register("user1", password, db_path)
    assert db.get_user("user1", db_path) is None, "No debe crearse el usuario si la política no se cumple"

def test_register_guarda_usuario(db_path):
    auth.register("User1", PASSWORD, db_path)
    user = db.get_user("user1", db_path)
    assert user is not None, "El usuario debe existir con el nombre normalizado"
    assert len(user["salt_auth"]) == 16 and len(user["salt_kek"]) == 16, "Ambas sales deben medir 16 bytes"
    assert user["salt_auth"] != user["salt_kek"], "Las dos sales deben ser distintas"
    assert len(user["auth_hash"]) == 32, "El hash de autenticación debe medir 32 bytes"
    assert len(user["sign_public_key"]) == 32, "La clave pública de firma debe medir 32 bytes"
    assert user["failed_attempts"] == 0, "El contador de intentos fallidos debe empezar a 0"

def test_register_no_guarda_la_password_en_claro(db_path):
    auth.register("user1", PASSWORD, db_path)
    user = db.get_user("user1", db_path)
    guardado = b"".join(bytes(user[c]) for c in (
        "salt_auth", "auth_hash", "salt_kek", "sign_public_key",
        "sign_private_key_enc"))
    assert PASSWORD.encode() not in guardado, "La contraseña en claro no debe guardarse en la base de datos"

def test_register_clave_de_firma_se_recupera_con_la_password(db_path):
    auth.register("user1", PASSWORD, db_path)
    user = db.get_user("user1", db_path)
    kek = keys.derive_kek(PASSWORD.encode(), user["salt_kek"])
    privada = keys.unwrap_key(
        kek, user["sign_private_key_enc"], keys.aad_sign_key(user["id"]))
    firma = firmas.firmar_mensaje(privada, b"hola", "prueba")
    resultado = firmas.verify(user["sign_public_key"], b"hola", firma, "prueba")
    assert resultado is True, "La clave privada recuperada debe producir firmas válidas"

def test_dos_usuarios_con_la_misma_password_guardan_datos_distintos(db_path):
    auth.register("user1", PASSWORD, db_path)
    auth.register("user2", PASSWORD, db_path)
    u1, u2 = db.get_user("user1", db_path), db.get_user("user2", db_path)
    assert u1["auth_hash"] != u2["auth_hash"], "Cada usuario debe tener su propia sal y hash"

def test_register_usuario_repetido(db_path):
    auth.register("user1", PASSWORD, db_path)
    for repetido in ["user1", "USER1", " User1 "]:
        with pytest.raises(UserExistsError):
            auth.register(repetido, PASSWORD, db_path)

def test_register_password_debil_no_crea_usuario(db_path):
    with pytest.raises(WeakPasswordError):
        auth.register("user1", "corta", db_path)
    assert db.get_user("user1", db_path) is None, "No debe crearse el usuario si la contraseña es débil"

def test_register_usuario_invalido_no_crea_nada(db_path):
    with pytest.raises(InvalidUsernameError):
        auth.register("user1;drop", PASSWORD, db_path)

# Crear usuario
@pytest.fixture
def usuario(db_path):
    """Un usuario 'user1' ya registrado."""
    auth.register("user1", PASSWORD, db_path)
    return "user1"

def _fallar(n, db_path):
    """Hace n intentos de login con contraseña incorrecta."""
    for _ in range(n):
        with pytest.raises(AuthError):
            auth.login("user1", "contraseña-incorrecta-123", db_path)

def test_login_correcto_devuelve_sesion(db_path, usuario):
    session = auth.login("user1", PASSWORD, db_path)
    user = db.get_user("user1", db_path)
    assert session.user_id == user["id"], "La sesión debe contener el ID del usuario"
    assert session.username == "user1", "La sesión debe contener el nombre normalizado"
    assert session.sign_public_key == user["sign_public_key"], "La clave pública de la sesión debe coincidir con la guardada"
    assert len(session.kek) == 32, "La KEK de sesión debe medir 32 bytes"
    assert len(session.sign_private_key) == 32, "La clave privada de sesión debe medir 32 bytes"
    firma = firmas.firmar_mensaje(session.sign_private_key, b"hola", "prueba")
    resultado = firmas.verify(session.sign_public_key, b"hola", firma, "prueba")
    assert resultado is True, "La clave privada de la sesión debe generar firmas válidas"

def test_login_no_distingue_mayusculas_en_el_usuario(db_path, usuario):
    session = auth.login(" USER1 ", PASSWORD, db_path)
    assert session.username == "user1", "El login debe normalizar mayúsculas y espacios del usuario"

def test_la_sesion_no_muestra_las_claves(db_path, usuario):
    session = auth.login("user1", PASSWORD, db_path)
    assert repr(session.kek) not in repr(session), "repr no debe mostrar la KEK"
    assert repr(session.sign_private_key) not in repr(session), "repr no debe mostrar la clave privada"

def test_login_password_incorrecta(db_path, usuario):
    with pytest.raises(AuthError):
        auth.login("user1", "contraseña-incorrecta-123", db_path)
    user = db.get_user("user1", db_path)
    assert user["failed_attempts"] == 1, "Un fallo de login debe incrementar el contador de intentos"

def test_usuario_inexistente_da_el_mismo_error_que_password_incorrecta(db_path, usuario):
    with pytest.raises(AuthError) as inexistente:
        auth.login("nadie", PASSWORD, db_path)
    with pytest.raises(AuthError) as incorrecta:
        auth.login("user1", "contraseña-incorrecta-123", db_path)
    assert str(inexistente.value) == str(incorrecta.value), "El mensaje no debe revelar si el usuario existe"

def test_login_con_entradas_mal_formadas(db_path, usuario):
    entradas = [
        ("user1;drop", PASSWORD),
        ("user1", ""),
        ("user1", None),
        (None, PASSWORD),
    ]
    for username, password in entradas:
        with pytest.raises(AuthError):
            auth.login(username, password, db_path)

def test_bloqueo_tras_demasiados_intentos(db_path, usuario):
    _fallar(auth.MAX_FAILED_ATTEMPTS, db_path)
    with pytest.raises(AccountLockedError):
        auth.login("user1", PASSWORD, db_path)  # ni con la contraseña correcta

def test_el_bloqueo_expira(db_path, usuario, monkeypatch):
    monkeypatch.setattr(auth, "LOCK_SECONDS", 0)  # el bloqueo dura 0 segundos
    _fallar(auth.MAX_FAILED_ATTEMPTS, db_path)
    session = auth.login("user1", PASSWORD, db_path)
    assert session.username == "user1", "El login debe funcionar una vez expirado el tiempo de bloqueo"

def test_login_correcto_pone_a_cero_los_intentos(db_path, usuario):
    _fallar(2, db_path)
    auth.login("user1", PASSWORD, db_path)
    user = db.get_user("user1", db_path)
    assert user["failed_attempts"] == 0, "Un login correcto debe reiniciar el contador de fallos a 0"

def test_clave_de_firma_manipulada_se_rechaza(db_path, usuario):
    user = db.get_user("user1", db_path)
    manipulada = bytearray(user["sign_private_key_enc"])
    manipulada[-1] ^= 1  # cambia un bit del tag
    with closing(db.get_connection(db_path)) as connection:
        with connection:
            connection.execute(
                "UPDATE users SET sign_private_key_enc = ? WHERE id = ?",
                (bytes(manipulada), user["id"]))
    with pytest.raises(AuthError):
        auth.login("user1", PASSWORD, db_path)


# certificados al registrarse 
def _verificar_cert(ca, pem, usage, username):
    return pki.verify_user_cert(
        pem, ca["cert"].read_bytes(), ca["crl"].read_bytes(), usage,
        username, ca["fingerprint"])

def test_register_emite_certificados_validos(db_path, ca_temporal):
    auth.register("user1", PASSWORD, db_path)
    user = db.get_user("user1", db_path)
    cert_firma = _verificar_cert(ca_temporal, bytes(user["sign_cert"]), pki.USAGE_SIGN, "user1")
    cert_cifrado = _verificar_cert(ca_temporal, bytes(user["enc_cert"]), pki.USAGE_ENC, "user1")
    assert pki.extract_ed25519_public_key(cert_firma) == bytes(user["sign_public_key"]), \
        "El certificado de firma debe certificar la clave de firma del usuario"
    assert pki.extract_rsa_public_key_der(cert_cifrado) == bytes(user["enc_public_key"]), \
        "El certificado de cifrado debe certificar la clave de cifrado del usuario"

def test_el_certificado_pertenece_solo_a_su_usuario(db_path, ca_temporal):
    auth.register("user1", PASSWORD, db_path)
    user = db.get_user("user1", db_path)
    with pytest.raises(CryptoError):
        _verificar_cert(ca_temporal, bytes(user["sign_cert"]), pki.USAGE_SIGN, "user2")

def test_login_devuelve_los_certificados_en_la_sesion(db_path, usuario):
    session = auth.login("user1", PASSWORD, db_path)
    user = db.get_user("user1", db_path)
    assert session.sign_cert == bytes(user["sign_cert"]), "La sesión debe llevar el certificado de firma"
    assert session.enc_cert == bytes(user["enc_cert"]), "La sesión debe llevar el certificado de cifrado"

def test_register_con_passphrase_de_la_ca_incorrecta_no_crea_usuario(db_path, monkeypatch):
    monkeypatch.setattr(auth, "PICBOX_CA_PASSPHRASE", "passphrase-incorrecta-larga")
    with pytest.raises(CryptoError):
        auth.register("user1", PASSWORD, db_path)
    assert db.get_user("user1", db_path) is None, "Si no se pueden emitir los certificados, no debe quedar un usuario a medias"

def test_register_sin_passphrase_da_error_de_configuracion(db_path, monkeypatch):
    """El error debe ser ConfigError para que la CLI lo muestre sin traceback."""
    monkeypatch.setattr(auth, "PICBOX_CA_PASSPHRASE", "")
    with pytest.raises(ConfigError):
        auth.register("user1", PASSWORD, db_path)
    assert db.get_user("user1", db_path) is None, "Sin CA configurada no debe crearse el usuario"

