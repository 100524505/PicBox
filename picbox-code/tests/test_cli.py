"""Tests de la CLI: funciones auxiliares y tratamiento de errores (sin pedir contraseñas ni tocar la BD real)."""
import argparse

import pytest
from picbox.app import cli, db
from picbox.app.exceptions import (AccountLockedError, AuthError,
                                   CollectionNotFoundError, ManifestError)
from picbox.crypto import aead
from picbox.crypto.exceptions import CryptoError


# funciones auxiliares
@pytest.mark.parametrize("texto,valor", [("255", 255), ("0xff", 255), ("0X10", 16)])
def test_serial_valido(texto, valor):
    assert cli._serial(texto) == valor


@pytest.mark.parametrize("texto", ["0", "-5", "abc", "", "0x", "1.5"])
def test_serial_invalido(texto):
    with pytest.raises(argparse.ArgumentTypeError):
        cli._serial(texto)


def test_formato_de_tamaños():
    assert cli._fmt_size(512) == "512.0 B"
    assert cli._fmt_size(2048) == "2.0 KB"
    assert cli._fmt_size(5 * 1024 * 1024) == "5.0 MB"


def test_motivos_de_revocacion_del_parser():
    parser = cli._build_parser()
    args = parser.parse_args(["revoke", "0x10", "--reason", "clave_comprometida"])
    assert args.serial == 16 and args.reason == "clave_comprometida"
    with pytest.raises(SystemExit):
        parser.parse_args(["revoke", "16", "--reason", "porque-si"])


def test_comandos_que_piden_usuario_y_los_que_no():
    parser = cli._build_parser()
    assert parser.parse_args(["collection-list"]).login is True
    for comando in (["pki-init"], ["register", "x"], ["revoke", "1"], ["crl-refresh"]):
        assert parser.parse_args(comando).login is False


# mensajes de error 
@pytest.mark.parametrize("excepcion,texto", [
    (AccountLockedError("x"), "Cuenta bloqueada"),
    (AuthError("x"), "Error de autenticación"),
    (CollectionNotFoundError("x"), "Colección no encontrada"),
    (ManifestError("x"), "Error de verificación"),
    (CryptoError("x"), "Error criptográfico"),
    (FileNotFoundError("x"), "Error de E/S"),
])
def test_mensaje_de_error_conocido(excepcion, texto):
    assert cli._mensaje_error(excepcion).startswith(texto)


def _main_con_error(monkeypatch, capsys, excepcion):
    """Ejecuta main() con un comando que lanza `excepcion`."""
    monkeypatch.setattr(db, "init_db", lambda *a, **k: None)
    monkeypatch.setattr(cli, "_login", lambda args: None)

    def comando(args, session):
        raise excepcion

    monkeypatch.setattr(cli, "cmd_login", comando)
    codigo = cli.main(["login", "-u", "alice"])
    return codigo, capsys.readouterr().err


def test_main_muestra_el_error_sin_traceback(monkeypatch, capsys):
    codigo, err = _main_con_error(monkeypatch, capsys, AuthError("Usuario o contraseña incorrectos"))
    assert codigo == 1 and "Usuario o contraseña incorrectos" in err and "Traceback" not in err


def test_main_error_inesperado_si_muestra_traceback(monkeypatch, capsys):
    with pytest.raises(RuntimeError):
        _main_con_error(monkeypatch, capsys, RuntimeError("fallo raro"))


def test_main_error_de_descifrado_no_debe_romper_la_cli(monkeypatch, capsys):
    """Contraseña de exportación incorrecta o fichero manipulado: debe salir un mensaje, no un traceback."""
    codigo, err = _main_con_error(monkeypatch, capsys, aead.DecryptionError("Verificación fallida"))
    assert codigo == 1 and "Traceback" not in err


def test_main_error_de_validacion_no_debe_romper_la_cli(monkeypatch, capsys):
    """Imagen que no es PNG/JPEG/GIF/WebP, nombre vacío, paquete que ya existe..."""
    codigo, err = _main_con_error(monkeypatch, capsys, ValueError("Solo se admiten imágenes PNG, JPEG, GIF o WebP"))
    assert codigo == 1 and "Solo se admiten" in err