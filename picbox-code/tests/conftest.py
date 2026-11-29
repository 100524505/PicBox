"""Hace importable la carpeta 'picbox-code' (el guion lo impide) con el nombre 'picbox'."""
import sys
from importlib.machinery import ModuleSpec
from importlib.util import module_from_spec
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # carpeta picbox-code

if "picbox" not in sys.modules:
    spec = ModuleSpec("picbox", None, is_package=True)
    spec.submodule_search_locations = [str(ROOT)]
    sys.modules["picbox"] = module_from_spec(spec)

import pytest

from picbox.crypto import pki

CA_PASSPHRASE = "passphrase-de-prueba-larga"


@pytest.fixture(scope="session")
def ca_temporal(tmp_path_factory):
    """Crea una CA de prueba en una carpeta temporal (una vez por sesión de tests).
    No toca la CA real ni depende de variables de entorno."""
    ca_dir = tmp_path_factory.mktemp("pki")
    fingerprint = pki.init_ca(ca_dir, CA_PASSPHRASE)
    return {
        "key": ca_dir / pki.CA_KEY_FILENAME,
        "cert": ca_dir / pki.CA_CERT_FILENAME,
        "crl": ca_dir / pki.CRL_FILENAME,
        "passphrase": CA_PASSPHRASE,
        "fingerprint": fingerprint,
    }


@pytest.fixture
def usar_ca_temporal(ca_temporal, monkeypatch):
    """Hace que auth use la CA de prueba en lugar de la real."""
    from picbox.app import auth
    monkeypatch.setattr(auth, "CA_KEY_PATH", ca_temporal["key"])
    monkeypatch.setattr(auth, "CA_CERT_PATH", ca_temporal["cert"])
    monkeypatch.setattr(auth, "PICBOX_CA_PASSPHRASE", ca_temporal["passphrase"])
    return ca_temporal