#!/usr/bin/env python3
"""CLI de PicBox. Ejecutar desde la raíz del proyecto: python -m picbox-code.app.cli 
"""
import argparse
import getpass
import logging
import sys
from pathlib import Path

from cryptography.x509 import ReasonFlags
from . import auth, colecciones, db  
from .exceptions import (
    AccountLockedError, AuthError, CollectionExistsError, ConfigError,
    CollectionNotFoundError, ImageNotFoundError, InvalidUsernameError,
    ManifestError, UserExistsError, UserNotFoundError, WeakPasswordError,
)
from ..config import CA_CERT_PATH, CA_CRL_PATH, CA_KEY_PATH
from ..crypto import pki  
from ..crypto.aead import DecryptionError
from ..crypto.exceptions import CryptoError

log = logging.getLogger(__name__)

class CliError(Exception):
    """Error en la CLI (entrada del usuario incorrecta)."""

# (excepción, prefijo del mensaje)
_ERRORES = (
    (InvalidUsernameError, "Nombre de usuario inválido"),
    (WeakPasswordError, "Contraseña débil"),
    (AccountLockedError, "Cuenta bloqueada"),
    (AuthError, "Error de autenticación"),
    (ConfigError, "Configuración"),
    (CollectionNotFoundError, "Colección no encontrada"),
    (ImageNotFoundError, "Imagen no encontrada"),
    (ManifestError, "Error de verificación"),
    (CryptoError, "Error criptográfico"),
    (DecryptionError, "Error de descifrado"),
    (ValueError, "Error"),
    (UserExistsError, "Error"),
    (UserNotFoundError, "Error"),
    (CollectionExistsError, "Error"),
    (CliError, "Error"),
    (OSError, "Error de E/S"),   # incluye FileNotFoundError y PermissionError
)

_MOTIVOS_REVOCACION = {
    "clave_comprometida": ReasonFlags.key_compromise,
    "sustituido": ReasonFlags.superseded,
    "cese": ReasonFlags.cessation_of_operation,
    "sin_especificar": ReasonFlags.unspecified,
}


# helpers
def _ask_new_password(label: str = "Contraseña", min_length: int = 0) -> str:
    """ pide una contraseña dos veces y comprueba que coinciden
    """
    first = getpass.getpass(f"{label}: ")
    if len(first) < min_length: # evita pedir la contraseña de nuevo antes de dar error
        raise CliError(f"{label}: mínimo {min_length} caracteres")
    if first != getpass.getpass(f"Repite {label.lower()}: "):
        raise CliError("Las contraseñas no coinciden")
    return first


def _login(args) -> auth.Session:
    username = args.user or input("Usuario: ").strip()
    return auth.login(username, getpass.getpass("Contraseña: "))


def _fmt_size(n: float) -> str:
    """Traduce los tamaños de imagen de bytes a algo más legible (unidades más grandes)"""
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _print_table(header: tuple, rows: list) -> None:
    """Da formato de tabla a lo que se va a imprimir para que sea más visual"""
    fmt = "{:<38} {:<30} {:>10}"
    print(fmt.format(*header))
    print("-" * 80)
    for row in rows:
        print(fmt.format(*row))


def _serial(text: str) -> int:
    """checkea si un número de serie es válido y lo pasa a int"""
    try:
        value = int(text, 0)
    except ValueError:
        value = 0
    if value <= 0:
        raise argparse.ArgumentTypeError(f"serie no válida: {text!r}")
    return value


# comandos
def cmd_pki_init(args, _):
    """Genera la CA, su certificado y una CRL vacía."""
    ca_dir = Path(CA_KEY_PATH).parent
    passphrase = _ask_new_password("Passphrase de la CA",
                                   pki.CA_PASSPHRASE_MIN_LENGTH)
    fingerprint = pki.init_ca(ca_dir, passphrase)
    print(f"CA generada en {ca_dir}")
    print(f"Fingerprint SHA-256:\n  {fingerprint}")
    print(f'\nPega en config.py o exporta:\n  PICBOX_CA_FINGERPRINT="{fingerprint}"')

def cmd_register(args, _):
    """registra un nuevo usuario"""
    auth.register(args.username, _ask_new_password())
    print(f"Usuario '{args.username}' registrado correctamente")

def cmd_login(args, _session):
    """comprueba las credenciales de un usuario"""
    print("Credenciales correctas")

def cmd_collection_create(args, session):
    """crea una colección (para usuarios autenticados)"""
    print(f"Colección creada: {colecciones.create_collection(session, args.name)}")

def cmd_collection_list(args, session):
    """muestra en una tabla las colecciones del usuario"""
    colls = colecciones.list_collections(session)
    if not colls:
        print("No tienes colecciones.")
        return
    _print_table(("ID", "Nombre", "Imágenes"),
                 [(c["id"], c["name"], c["n_images"]) for c in colls])


def cmd_collection_delete(args, session):
    """elimina una coleección del usuario"""
    colecciones.delete_collection(session, args.collection_id)
    print(f"Colección '{args.collection_id}' eliminada")


def cmd_image_add(args, session):
    """comprueba que el archivo existe y su tamaño es válido y lo añade a la colección"""
    path = Path(args.file)
    if not path.is_file():
        raise CliError(f"No existe el fichero: {path}")
    if path.stat().st_size > colecciones.MAX_IMAGE_BYTES:
        raise CliError(f"El fichero supera {_fmt_size(colecciones.MAX_IMAGE_BYTES)}")
    image_id = colecciones.add_image(
        session, args.collection_id, path.name, path.read_bytes())
    print(f"Imagen añadida: {image_id}")


def cmd_image_list(args, session):
    """muestra las imágenes de una colección"""
    images = colecciones.list_images(session, args.collection_id)
    if not images:
        print("La colección no tiene imágenes.")
        return
    _print_table(("ID", "Nombre", "Tamaño"),
                 [(i["id"], i["filename"], _fmt_size(i["size_bytes"])) for i in images])


def cmd_image_show(args, session):
    """descifra una imagen de la colección"""
    filename, data = colecciones.read_image(session, args.image_id)
    # El nombre viene del manifiesto: se queda solo con el nombre base para que un paquete no pueda escribir fuera del directorio actual.
    out = Path(args.out) if args.out else Path(Path(filename).name)
    if out.exists():
        raise CliError(f"{out} ya existe; usa --out con otro nombre")
    out.write_bytes(data)
    print(f"Imagen recuperada: {out} ({_fmt_size(len(data))})")


def cmd_image_delete(args, session):
    """elimina una imagen dado su identificador"""
    colecciones.delete_image(session, args.image_id)
    print(f"Imagen '{args.image_id}' eliminada")


def cmd_export(args, session):
    """exporta una colección a un zip cifrado con contraseña o mediante RSA"""
    if args.to_user: # exportacion dirigida
        if args.password:
            raise CliError("Usa --password o --to-user, no ambos")
        out = colecciones.export_collection(
            session, args.collection_id, args.output,
            to_user=args.to_user,
        )
    else: #exportacion con contraseña
        password = args.password or _ask_new_password("Contraseña de exportación")
        out = colecciones.export_collection(
            session, args.collection_id, args.output,
            password=password,
        )
    print(f"Paquete exportado: {out}")


def cmd_import(args, session):
    """importa una colección pidiendo su contraseña"""
    password = args.password
    if password is None:
        try:
            cid = colecciones.import_collection(
                session, args.package, password=None, new_name=args.name)
            print(f"Colección importada: {cid}")
            return
        except ManifestError as exc:
            if "requiere contraseña" not in str(exc):
                raise
            password = getpass.getpass("Contraseña de exportación: ")
    cid = colecciones.import_collection(
        session, args.package, password=password, new_name=args.name)
    print(f"Colección importada: {cid}")


def cmd_revoke(args, _):
    """revoca un certificado de usuario"""
    passphrase = getpass.getpass("Passphrase de la CA: ")
    pki.revoke_cert(CA_KEY_PATH, CA_CERT_PATH, CA_CRL_PATH, args.serial,
                    passphrase, reason=_MOTIVOS_REVOCACION.get(args.reason))
    print(f"Certificado {args.serial} (0x{args.serial:x}) revocado")

def cmd_crl_refresh(args, _):
    """renueva la CRL de la CA"""
    passphrase = getpass.getpass("Passphrase de la CA: ")
    pki.renew_crl(CA_KEY_PATH, CA_CERT_PATH, CA_CRL_PATH, passphrase)
    print("CRL renovada correctamente")

# parser
_USER_OPT = argparse.ArgumentParser(add_help=False)
_USER_OPT.add_argument("-u", "--user", help="Usuario (si se omite, se pide)")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="picbox",
        description="PicBox: almacenamiento cifrado de imágenes y colecciones privadas.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Activa logging DEBUG (antes del comando)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    def add(name, func, help_, login=True):
        p = sub.add_parser(name, help=help_, parents=[_USER_OPT] if login else [])
        p.set_defaults(func=func, login=login)
        return p

    add("pki-init", cmd_pki_init, "Inicializa la CA (una sola vez)", login=False)
    add("register", cmd_register, "Registra un usuario nuevo",
        login=False).add_argument("username")
    add("login", cmd_login, "Verifica credenciales")

    add("collection-create", cmd_collection_create,
        "Crea una colección").add_argument("name")
    add("collection-list", cmd_collection_list, "Lista tus colecciones")
    add("collection-delete", cmd_collection_delete,
        "Elimina una colección").add_argument("collection_id")

    p = add("image-add", cmd_image_add, "Añade una imagen a una colección")
    p.add_argument("collection_id")
    p.add_argument("file")
    add("image-list", cmd_image_list,
        "Lista imágenes de una colección").add_argument("collection_id")
    p = add("image-show", cmd_image_show, "Descifra una imagen a disco")
    p.add_argument("image_id")
    p.add_argument("--out", help="Fichero de salida (por defecto, el original)")
    add("image-delete", cmd_image_delete, "Elimina una imagen").add_argument("image_id")

    p = add("export", cmd_export, "Exporta una colección a un ZIP firmado")
    p.add_argument("collection_id")
    p.add_argument("output")
    p.add_argument("--password", help="Exportar con contraseña compartida")
    p.add_argument("--to-user", dest="to_user", help="Exportar cifrado para ese usuario (RSA-OAEP)")
    
    p = add("import", cmd_import, "Importa una colección desde un ZIP")
    p.add_argument("package")
    
    p.add_argument("--password", help="Contraseña de exportación (si aplica)")
    p.add_argument("--name", help="Nombre para la nueva colección")

    p = add("revoke", cmd_revoke, "Revoca un certificado por su serie", login=False)
    p.add_argument("serial", type=_serial, help="Serie en decimal o 0x...")
    p.add_argument("--reason", choices=sorted(_MOTIVOS_REVOCACION),
                   help="Motivo de revocación")

    add("crl-refresh", cmd_crl_refresh, "Renueva la CRL", login=False)

    return parser


# main
def _mensaje_error(exc: Exception):
    for tipo, prefijo in _ERRORES:
        if isinstance(exc, tipo):
            return f"{prefijo}: {exc}"
    return None


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    try:
        db.init_db() 
        session = _login(args) if args.login else None
        args.func(args, session)
    except KeyboardInterrupt:
        print("\nInterrumpido", file=sys.stderr)
        return 130
    except Exception as exc:
        message = _mensaje_error(exc)
        if message is None:
            raise   # fallo inesperado: que se vea el traceback
        log.debug("Detalle del error", exc_info=True)
        print(message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())