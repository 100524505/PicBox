"""Inicializa la CA de PicBox. Ejecutar UNA VEZ desde la raíz:
    python scripts/pki_init.py
"""
import getpass
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from crypto import pki


CA_DIR = Path(__file__).resolve().parent.parent / "data" / "pki"


def _get_passphrase() -> str:
    env = os.environ.get("PICBOX_CA_PASSPHRASE")
    if env:
        return env
    p1 = getpass.getpass("Passphrase para la CA: ")
    p2 = getpass.getpass("Repite la passphrase: ")
    if p1 != p2:
        print("Las passphrases no coinciden", file=sys.stderr)
        sys.exit(1)
    return p1


if __name__ == "__main__":
    from crypto.exceptions import CryptoError
    try:
        fp = pki.init_ca(CA_DIR, passphrase=_get_passphrase())
    except CryptoError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)
        
    print(f"\nCA generada en {CA_DIR}")
    print(f'Fingerprint SHA-256:\n  {fp}')
    print(f'\nPega en config.py o exporta:\n  PICBOX_CA_FINGERPRINT="{fp}"')