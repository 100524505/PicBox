"""Configuración de PicBox: guarda los valores sensibles fuera de la base de datos para evitar que comprometiendola el atacante pueda manipularlos"""
import os
from pathlib import Path

# Fingerprint SHA-256 de la CA, se rellena tras ejecutar scripts/pki_init.py
PICBOX_CA_FINGERPRINT = os.environ.get(
    "PICBOX_CA_FINGERPRINT",
    "REEMPLAZA_ESTO_TRAS_EJECUTAR_pki_init.py",
)

# Passphrase de la CA para emitir certificados en el registro
PICBOX_CA_PASSPHRASE = os.environ.get("PICBOX_CA_PASSPHRASE", "")

_PKI_DIR = Path(__file__).resolve().parent / "data" / "pki"
CA_KEY_PATH = _PKI_DIR / "ca_key.pem"
CA_CERT_PATH = _PKI_DIR / "ca_cert.pem"
CA_CRL_PATH = _PKI_DIR / "crl.pem"