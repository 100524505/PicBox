import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from picbox.crypto import asimetrico, firmas, pki
from picbox.crypto.exceptions import CryptoError

PASSPHRASE = "passphrase-de-prueba-larga"


# ayudas 
def _crear_ca(carpeta):
    """Crea una CA en una carpeta y devuelve sus rutas y su huella."""
    fingerprint = pki.init_ca(carpeta, PASSPHRASE)
    return {
        "key": carpeta / pki.CA_KEY_FILENAME,
        "cert": carpeta / pki.CA_CERT_FILENAME,
        "crl": carpeta / pki.CRL_FILENAME,
        "passphrase": PASSPHRASE,
        "fingerprint": fingerprint,
    }


@pytest.fixture
def ca_propia(tmp_path):
    """Una CA solo para este test (los tests que revocan la modifican)."""
    return _crear_ca(tmp_path / "ca1")


@pytest.fixture
def ca_falsa(tmp_path):
    """Otra CA distinta, para simular a un atacante."""
    return _crear_ca(tmp_path / "ca_falsa")


def _emitir(ca, username, usage):
    """Emite un certificado y devuelve (certificado_pem, clave_publica)."""
    if usage == pki.USAGE_SIGN:
        _, public = firmas.generar_claves()
    else:
        _, public = asimetrico.generar_claves()
    pem = pki.issue_user_cert(ca["key"], ca["cert"], username, public,
                              usage, ca["passphrase"])
    return pem, public


def _verificar(ca, pem, usage, username="alice", fingerprint=None):
    return pki.verify_user_cert(
        pem, ca["cert"].read_bytes(), ca["crl"].read_bytes(), usage,
        username, fingerprint or ca["fingerprint"])


def _adelantar_reloj(monkeypatch, dias):
    ahora = pki._now
    monkeypatch.setattr(pki, "_now", lambda: ahora() + datetime.timedelta(days=dias))


# ---------- pruebas positivas ----------
def test_init_ca_crea_clave_certificado_y_crl(ca_propia):
    assert ca_propia["key"].exists() and ca_propia["cert"].exists() and ca_propia["crl"].exists()
    assert pki.fingerprint(ca_propia["cert"].read_bytes()) == ca_propia["fingerprint"], \
        "La huella devuelta debe ser la del certificado de la CA"
    assert len(ca_propia["fingerprint"]) == 64, "SHA-256 en hexadecimal son 64 caracteres"


def test_certificado_de_firma_se_verifica(ca_propia):
    pem, public = _emitir(ca_propia, "alice", pki.USAGE_SIGN)
    cert = _verificar(ca_propia, pem, pki.USAGE_SIGN)
    assert pki.extract_ed25519_public_key(cert) == public, \
        "La clave del certificado debe ser la que se certificó"


def test_certificado_de_cifrado_se_verifica(ca_propia):
    pem, public = _emitir(ca_propia, "alice", pki.USAGE_ENC)
    cert = _verificar(ca_propia, pem, pki.USAGE_ENC)
    assert pki.extract_rsa_public_key_der(cert) == public, \
        "La clave del certificado debe ser la que se certificó"


# creación y emisión: pruebas negativas 
def test_no_se_sobrescribe_una_ca_existente(ca_propia, tmp_path):
    with pytest.raises(CryptoError):
        pki.init_ca(ca_propia["key"].parent, PASSPHRASE)


def test_passphrase_de_la_ca_demasiado_corta(tmp_path):
    with pytest.raises(CryptoError):
        pki.init_ca(tmp_path / "ca_corta", "corta")


def test_emitir_con_passphrase_incorrecta(ca_propia):
    _, public = firmas.generar_claves()
    with pytest.raises(CryptoError):
        pki.issue_user_cert(ca_propia["key"], ca_propia["cert"], "alice", public,
                            pki.USAGE_SIGN, "otra-passphrase-incorrecta")


def test_emitir_con_uso_no_valido(ca_propia):
    _, public = firmas.generar_claves()
    with pytest.raises(CryptoError):
        pki.issue_user_cert(ca_propia["key"], ca_propia["cert"], "alice", public,
                            "otro-uso", ca_propia["passphrase"])


def test_no_se_certifica_una_clave_rsa_pequena(ca_propia):
    pequena = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    public = pequena.public_key().public_bytes(
        pki.serialization.Encoding.DER,
        pki.serialization.PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(CryptoError):
        pki.issue_user_cert(ca_propia["key"], ca_propia["cert"], "alice", public,
                            pki.USAGE_ENC, ca_propia["passphrase"])


# verificación: pruebas negativas 
def test_certificado_de_otro_usuario_se_rechaza(ca_propia):
    pem, _ = _emitir(ca_propia, "mallory", pki.USAGE_SIGN)
    with pytest.raises(CryptoError):
        _verificar(ca_propia, pem, pki.USAGE_SIGN, username="alice")


def test_certificado_con_uso_equivocado_se_rechaza(ca_propia):
    pem, _ = _emitir(ca_propia, "alice", pki.USAGE_SIGN)
    with pytest.raises(CryptoError):
        _verificar(ca_propia, pem, pki.USAGE_ENC)


def test_certificado_firmado_por_otra_ca_se_rechaza(ca_propia, ca_falsa):
    pem, _ = _emitir(ca_falsa, "alice", pki.USAGE_SIGN)
    with pytest.raises(CryptoError):
        _verificar(ca_propia, pem, pki.USAGE_SIGN)


def test_ca_falsa_se_rechaza_por_la_huella(ca_propia, ca_falsa):
    """Ataque: el atacante usa su propia CA y su propia CRL, todo coherente entre sí.
    Solo la huella fijada de la CA real lo detecta."""
    pem, _ = _emitir(ca_falsa, "alice", pki.USAGE_SIGN)
    assert _verificar(ca_falsa, pem, pki.USAGE_SIGN, fingerprint=ca_falsa["fingerprint"]), \
        "Sin la huella fijada, la CA falsa sería aceptada"
    with pytest.raises(CryptoError):
        _verificar(ca_falsa, pem, pki.USAGE_SIGN, fingerprint=ca_propia["fingerprint"])


def test_certificado_modificado_se_rechaza(ca_propia):
    pem, _ = _emitir(ca_propia, "alice", pki.USAGE_SIGN)
    lineas = pem.decode().splitlines()
    medio = len(lineas) // 2
    lineas[medio] = lineas[medio][:-3] + ("AAA" if not lineas[medio].endswith("AAA") else "BBB")
    manipulado = "\n".join(lineas).encode()
    with pytest.raises(CryptoError):
        _verificar(ca_propia, manipulado, pki.USAGE_SIGN)


def test_certificado_caducado_se_rechaza(ca_propia, monkeypatch):
    pem, _ = _emitir(ca_propia, "alice", pki.USAGE_SIGN)
    _adelantar_reloj(monkeypatch, pki.USER_VALIDITY_DAYS + 1)
    # la CRL también caducaría, así que la regeneramos con el reloj ya adelantado
    pki.revoke_cert(ca_propia["key"], ca_propia["cert"], ca_propia["crl"],
                    12345, ca_propia["passphrase"])
    with pytest.raises(CryptoError):
        _verificar(ca_propia, pem, pki.USAGE_SIGN)


# revocación 
def test_certificado_revocado_se_rechaza(ca_propia):
    pem, _ = _emitir(ca_propia, "alice", pki.USAGE_SIGN)
    cert = _verificar(ca_propia, pem, pki.USAGE_SIGN)  # antes de revocar, es válido
    pki.revoke_cert(ca_propia["key"], ca_propia["cert"], ca_propia["crl"],
                    cert.serial_number, ca_propia["passphrase"],
                    reason=x509.ReasonFlags.key_compromise)
    assert pki.is_revoked(ca_propia["crl"].read_bytes(), cert.serial_number)
    with pytest.raises(CryptoError, match="revocado"):
        _verificar(ca_propia, pem, pki.USAGE_SIGN)


def test_revocar_un_certificado_no_afecta_a_los_demas(ca_propia):
    pem_a, _ = _emitir(ca_propia, "alice", pki.USAGE_SIGN)
    pem_b, _ = _emitir(ca_propia, "bob", pki.USAGE_SIGN)
    cert_a = _verificar(ca_propia, pem_a, pki.USAGE_SIGN)
    pki.revoke_cert(ca_propia["key"], ca_propia["cert"], ca_propia["crl"],
                    cert_a.serial_number, ca_propia["passphrase"])
    assert _verificar(ca_propia, pem_b, pki.USAGE_SIGN, username="bob")


def test_revocar_dos_veces_no_cambia_la_crl(ca_propia):
    pem, _ = _emitir(ca_propia, "alice", pki.USAGE_SIGN)
    serial = _verificar(ca_propia, pem, pki.USAGE_SIGN).serial_number
    args = (ca_propia["key"], ca_propia["cert"], ca_propia["crl"], serial,
            ca_propia["passphrase"])
    pki.revoke_cert(*args)
    despues_de_una = ca_propia["crl"].read_bytes()
    pki.revoke_cert(*args)
    assert ca_propia["crl"].read_bytes() == despues_de_una, \
        "Revocar un certificado ya revocado no debe tocar la CRL"


def test_numero_de_serie_no_valido_al_revocar(ca_propia):
    for serie in (0, -5, "123", None):
        with pytest.raises(CryptoError):
            pki.revoke_cert(ca_propia["key"], ca_propia["cert"], ca_propia["crl"],
                            serie, ca_propia["passphrase"])


# CRL
def test_crl_caducada_se_rechaza(ca_propia, monkeypatch):
    pem, _ = _emitir(ca_propia, "alice", pki.USAGE_SIGN)
    _adelantar_reloj(monkeypatch, pki.CRL_VALIDITY_DAYS + 1)
    with pytest.raises(CryptoError):
        _verificar(ca_propia, pem, pki.USAGE_SIGN)


def test_crl_de_otra_ca_se_rechaza(ca_propia, ca_falsa):
    """Ataque: sustituir la CRL por una vacía firmada por otra CA."""
    pem, _ = _emitir(ca_propia, "alice", pki.USAGE_SIGN)
    with pytest.raises(CryptoError):
        pki.verify_user_cert(pem, ca_propia["cert"].read_bytes(),
                             ca_falsa["crl"].read_bytes(), pki.USAGE_SIGN,
                             "alice", ca_propia["fingerprint"])


def test_crl_con_formato_invalido():
    with pytest.raises(CryptoError):
        pki.load_crl(b"esto no es una crl")


def test_renovar_la_crl_la_hace_valida_otra_vez(ca_propia, monkeypatch):
    pem, _ = _emitir(ca_propia, "alice", pki.USAGE_SIGN)
    _adelantar_reloj(monkeypatch, pki.CRL_VALIDITY_DAYS + 1)
    with pytest.raises(CryptoError):
        _verificar(ca_propia, pem, pki.USAGE_SIGN)  # la CRL ha caducado
    pki.renew_crl(ca_propia["key"], ca_propia["cert"], ca_propia["crl"],
                  ca_propia["passphrase"])
    assert _verificar(ca_propia, pem, pki.USAGE_SIGN), "Tras renovarla, el certificado vuelve a verificarse"


def test_renovar_la_crl_conserva_los_revocados(ca_propia):
    pem, _ = _emitir(ca_propia, "alice", pki.USAGE_SIGN)
    serial = _verificar(ca_propia, pem, pki.USAGE_SIGN).serial_number
    pki.revoke_cert(ca_propia["key"], ca_propia["cert"], ca_propia["crl"],
                    serial, ca_propia["passphrase"])
    pki.renew_crl(ca_propia["key"], ca_propia["cert"], ca_propia["crl"],
                  ca_propia["passphrase"])
    assert pki.is_revoked(ca_propia["crl"].read_bytes(), serial), "Renovar no debe olvidar los revocados"