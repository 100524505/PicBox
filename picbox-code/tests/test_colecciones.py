"""Tests de colecciones: imágenes cifradas, exportación (contraseña y dirigida) e importación."""
import datetime
import json
import os
import sqlite3
import zipfile

import pytest
from picbox.app import auth, colecciones, db, keys
from picbox.app.exceptions import (CollectionExistsError, CollectionNotFoundError, ImageNotFoundError,
                                   ManifestError, WeakPasswordError)
from picbox.crypto import aead, firmas, pki

PASSWORD = "frase-muy-larga-2417"
EXPORT_PASSWORD = "clave-de-exportacion-1"
CA_PASSPHRASE = "passphrase-de-prueba-larga"

PNG = b"\x89PNG\r\n\x1a\n"


def _png(n=200):
    """Bytes que empiezan como un PNG (lo que mira _check_image_type)."""
    return PNG + os.urandom(n)


# entorno aislado: BD, CA, carpeta de imágenes 
@pytest.fixture
def entorno(tmp_path, monkeypatch):
    """BD, CA y carpeta de imágenes temporales: no se toca nada real."""
    ca_dir = tmp_path / "pki"
    fingerprint = pki.init_ca(ca_dir, CA_PASSPHRASE)
    ca = {"key": ca_dir / pki.CA_KEY_FILENAME, "cert": ca_dir / pki.CA_CERT_FILENAME,
          "crl": ca_dir / pki.CRL_FILENAME, "passphrase": CA_PASSPHRASE}

    # auth usa la CA de prueba para emitir certificados
    monkeypatch.setattr(auth, "CA_KEY_PATH", ca["key"])
    monkeypatch.setattr(auth, "CA_CERT_PATH", ca["cert"])
    monkeypatch.setattr(auth, "PICBOX_CA_PASSPHRASE", CA_PASSPHRASE)
    # colecciones usa la CA de prueba para verificar certificados
    monkeypatch.setattr(colecciones, "CA_CERT_PATH", ca["cert"])
    monkeypatch.setattr(colecciones, "CA_CRL_PATH", ca["crl"])
    monkeypatch.setattr(colecciones, "PICBOX_CA_FINGERPRINT", fingerprint)
    monkeypatch.setattr(colecciones, "STORAGE_DIR", tmp_path / "images")

    # los valores por defecto de db_path se fijan al definir las funciones,
    # así que redirigimos la conexión en vez de DB_PATH
    ruta_db = tmp_path / "test.db"
    abrir_original = db.get_connection
    monkeypatch.setattr(db, "get_connection", lambda *_a, **_k: abrir_original(ruta_db))
    db.init_db()
    return ca


def _usuario(nombre):
    auth.register(nombre, PASSWORD)
    return auth.login(nombre, PASSWORD)


@pytest.fixture
def alice(entorno):
    return _usuario("alice")


@pytest.fixture
def bob(entorno):
    return _usuario("bobby")


@pytest.fixture
def coleccion(alice):
    """Colección de alice con dos imágenes. Devuelve (id_coleccion, [(id, nombre, bytes)])."""
    cid = colecciones.create_collection(alice, "vacaciones")
    imagenes = []
    for nombre in ("playa.png", "monte.png"):
        datos = _png()
        imagenes.append((colecciones.add_image(alice, cid, nombre, datos), nombre, datos))
    return cid, imagenes


def _reescribir_zip(origen, destino, cambios=None, quitar=(), extra=None):
    """Copia un paquete cambiando/quitando/añadiendo ficheros (para simular manipulaciones)."""
    cambios = cambios or {}
    with zipfile.ZipFile(origen) as zin, zipfile.ZipFile(destino, "w") as zout:
        for info in zin.infolist():
            if info.filename in quitar:
                continue
            zout.writestr(info.filename, cambios.get(info.filename, zin.read(info.filename)))
        for nombre, datos in (extra or {}).items():
            zout.writestr(nombre, datos)
    return destino


# colecciones 
def test_crear_y_listar_colecciones(alice):
    cid = colecciones.create_collection(alice, "  fotos  ")
    lista = colecciones.list_collections(alice)
    assert [c["id"] for c in lista] == [cid]
    assert lista[0]["name"] == "fotos" and lista[0]["n_images"] == 0


@pytest.mark.parametrize("nombre", ["", "   ", "a" * (colecciones.COLLECTION_NAME_MAX_LENGTH + 1), None])
def test_nombre_de_coleccion_invalido(alice, nombre):
    with pytest.raises(ValueError):
        colecciones.create_collection(alice, nombre)


def test_cada_usuario_ve_solo_sus_colecciones(alice, bob):
    colecciones.create_collection(alice, "de-alice")
    assert colecciones.list_collections(bob) == []


def test_no_se_puede_usar_una_coleccion_ajena(alice, bob, coleccion):
    cid, _ = coleccion
    with pytest.raises(CollectionNotFoundError):
        colecciones.list_images(bob, cid)
    with pytest.raises(CollectionNotFoundError):
        colecciones.add_image(bob, cid, "x.png", _png())
    with pytest.raises(CollectionNotFoundError):
        colecciones.delete_collection(bob, cid)


# imágenes
def test_cifrar_y_descifrar_imagen(alice, coleccion):
    _, imagenes = coleccion
    for image_id, nombre, datos in imagenes:
        assert colecciones.read_image(alice, image_id) == (nombre, datos)


def test_el_fichero_en_disco_no_contiene_la_imagen_en_claro(alice, coleccion):
    _, imagenes = coleccion
    image_id, _, datos = imagenes[0]
    en_disco = (colecciones.STORAGE_DIR / f"{image_id}.enc").read_bytes()
    assert datos not in en_disco and PNG not in en_disco
    assert len(en_disco) == len(datos) + 28, "nonce (12) + etiqueta (16)"


def test_list_images_descifra_los_nombres(alice, coleccion):
    cid, imagenes = coleccion
    nombres = {i["filename"] for i in colecciones.list_images(alice, cid)}
    assert nombres == {"playa.png", "monte.png"}


@pytest.mark.parametrize("nombre,datos", [
    ("a.png", _png()),
    ("a.PNG", _png()),
    ("a.jpg", b"\xff\xd8\xff\xe0" + b"x" * 50),
    ("a.jpeg", b"\xff\xd8\xff\xe0" + b"x" * 50),
    ("a.gif", b"GIF89a" + b"x" * 50),
    ("a.gif", b"GIF87a" + b"x" * 50),
    ("a.webp", b"RIFF\x00\x00\x00\x00WEBP" + b"x" * 50),
])
def test_tipos_de_imagen_admitidos(alice, coleccion, nombre, datos):
    cid, _ = coleccion
    image_id = colecciones.add_image(alice, cid, nombre, datos)
    assert colecciones.read_image(alice, image_id)[1] == datos


@pytest.mark.parametrize("nombre,datos", [
    ("notas.png", b"esto es texto, no una imagen"),     # texto con extensión de imagen
    ("notas.txt", b"esto es texto"),
    ("foto.txt", _png()),                                # imagen con extensión de texto
    ("foto.jpg", _png()),                                # extensión que no corresponde al contenido
    ("foto.png", b"\xff\xd8\xff\xe0" + b"x" * 50),       # JPEG con extensión png
    ("programa.png", b"MZ\x90\x00" + b"x" * 50),         # ejecutable disfrazado
    ("falso.webp", b"RIFF\x00\x00\x00\x00WAVE" + b"x" * 50),
])
def test_tipos_no_admitidos_se_rechazan(alice, coleccion, nombre, datos):
    cid, imagenes = coleccion
    with pytest.raises(ValueError):
        colecciones.add_image(alice, cid, nombre, datos)
    assert len(colecciones.list_images(alice, cid)) == len(imagenes), "no se debe guardar nada"
    assert len(list(colecciones.STORAGE_DIR.glob("*.enc"))) == len(imagenes)


@pytest.mark.parametrize("datos", [b"", "texto", None, bytearray(PNG)])
def test_imagen_vacia_o_que_no_es_bytes(alice, coleccion, datos):
    with pytest.raises(ValueError):
        colecciones.add_image(alice, coleccion[0], "a.png", datos)


def test_imagen_demasiado_grande(alice, coleccion, monkeypatch):
    monkeypatch.setattr(colecciones, "MAX_IMAGE_BYTES", 100)
    with pytest.raises(ValueError):
        colecciones.add_image(alice, coleccion[0], "a.png", _png(500))


def test_no_se_puede_leer_ni_borrar_una_imagen_ajena(alice, bob, coleccion):
    image_id = coleccion[1][0][0]
    with pytest.raises(ImageNotFoundError):
        colecciones.read_image(bob, image_id)
    with pytest.raises(ImageNotFoundError):
        colecciones.delete_image(bob, image_id)
    assert colecciones.read_image(alice, image_id), "la imagen de alice sigue intacta"


def test_fichero_cifrado_manipulado_se_detecta(alice, coleccion):
    image_id = coleccion[1][0][0]
    ruta = colecciones.STORAGE_DIR / f"{image_id}.enc"
    datos = bytearray(ruta.read_bytes())
    datos[20] ^= 1
    ruta.write_bytes(bytes(datos))
    with pytest.raises(ManifestError):
        colecciones.read_image(alice, image_id)


def test_fichero_cifrado_desaparecido(alice, coleccion):
    image_id = coleccion[1][0][0]
    (colecciones.STORAGE_DIR / f"{image_id}.enc").unlink()
    with pytest.raises(ImageNotFoundError):
        colecciones.read_image(alice, image_id)


def test_borrar_imagen_borra_el_fichero(alice, coleccion):
    image_id = coleccion[1][0][0]
    colecciones.delete_image(alice, image_id)
    assert not (colecciones.STORAGE_DIR / f"{image_id}.enc").exists()
    with pytest.raises(ImageNotFoundError):
        colecciones.read_image(alice, image_id)


def test_borrar_coleccion_borra_imagenes_y_ficheros(alice, coleccion):
    cid, _ = coleccion
    colecciones.delete_collection(alice, cid)
    assert colecciones.list_collections(alice) == []
    assert list(colecciones.STORAGE_DIR.glob("*.enc")) == []


def test_la_clave_de_la_imagen_esta_ligada_a_su_id(alice, coleccion):
    """Si se intercambian las claves envueltas entre dos imágenes, no se pueden recuperar (AAD)."""
    _, imagenes = coleccion
    fila_a = db.get_image(imagenes[0][0], alice.user_id)
    fila_b = db.get_image(imagenes[1][0], alice.user_id)
    with pytest.raises(aead.DecryptionError):
        keys.unwrap_key(alice.kek, fila_b["wrapped_file_key"],
                        keys.aad_file_key(alice.user_id, fila_a["id"]))


# exportación e importación con contraseña 
def test_exportar_e_importar_con_contraseña(alice, bob, coleccion, tmp_path):
    cid, imagenes = coleccion
    paquete = colecciones.export_collection(alice, cid, tmp_path / "p.zip", password=EXPORT_PASSWORD)
    nuevo = colecciones.import_collection(bob, paquete, password=EXPORT_PASSWORD)

    assert colecciones.list_collections(bob)[0]["name"] == "vacaciones"
    importadas = {i["filename"]: i["id"] for i in colecciones.list_images(bob, nuevo)}
    assert set(importadas) == {"playa.png", "monte.png"}
    for _, nombre, datos in imagenes:
        assert colecciones.read_image(bob, importadas[nombre]) == (nombre, datos)
    # re-cifradas con las claves de bob: los ids de imagen no se reutilizan como fichero de alice
    assert not set(importadas.values()) & {i[0] for i in imagenes}


def test_el_paquete_no_lleva_nada_en_claro(alice, coleccion, tmp_path):
    cid, imagenes = coleccion
    paquete = colecciones.export_collection(alice, cid, tmp_path / "p.zip", password=EXPORT_PASSWORD)
    contenido = paquete.read_bytes()
    assert EXPORT_PASSWORD.encode() not in contenido
    for _, nombre, datos in imagenes:
        assert datos not in contenido and PNG not in contenido


def test_importar_con_nombre_nuevo(alice, bob, coleccion, tmp_path):
    cid, _ = coleccion
    paquete = colecciones.export_collection(alice, cid, tmp_path / "p.zip", password=EXPORT_PASSWORD)
    colecciones.import_collection(bob, paquete, password=EXPORT_PASSWORD, new_name="de-alice")
    assert colecciones.list_collections(bob)[0]["name"] == "de-alice"


def test_exportar_solo_algunas_imagenes_con_contraseña(alice, bob, coleccion, tmp_path):
    cid, imagenes = coleccion
    paquete = colecciones.export_collection(alice, cid, tmp_path / "p.zip",
                                            password=EXPORT_PASSWORD, image_ids=[imagenes[0][0]])
    nuevo = colecciones.import_collection(bob, paquete, password=EXPORT_PASSWORD)
    assert [i["filename"] for i in colecciones.list_images(bob, nuevo)] == ["playa.png"]


def test_contraseña_de_exportacion_corta(alice, coleccion, tmp_path):
    with pytest.raises(WeakPasswordError):
        colecciones.export_collection(alice, coleccion[0], tmp_path / "p.zip", password="corta")
    assert not (tmp_path / "p.zip").exists()


def test_contraseña_incorrecta_al_importar_no_deja_nada(alice, bob, coleccion, tmp_path):
    paquete = colecciones.export_collection(alice, coleccion[0], tmp_path / "p.zip", password=EXPORT_PASSWORD)
    with pytest.raises(aead.DecryptionError):
        colecciones.import_collection(bob, paquete, password="otra-clave-distinta-9")
    assert colecciones.list_collections(bob) == [], "rollback: no queda colección a medias"
    assert len(list(colecciones.STORAGE_DIR.glob("*.enc"))) == 2, "solo los ficheros de alice"


def test_importar_sin_contraseña_un_paquete_con_contraseña(alice, bob, coleccion, tmp_path):
    paquete = colecciones.export_collection(alice, coleccion[0], tmp_path / "p.zip", password=EXPORT_PASSWORD)
    with pytest.raises(ManifestError, match="requiere contraseña"):
        colecciones.import_collection(bob, paquete)


def test_modos_de_exportacion_invalidos(alice, bob, coleccion, tmp_path):
    cid, _ = coleccion
    with pytest.raises(ValueError):
        colecciones.export_collection(alice, cid, tmp_path / "a.zip")   # ningún modo
    with pytest.raises(ValueError):
        colecciones.export_collection(alice, cid, tmp_path / "b.zip",
                                      password=EXPORT_PASSWORD, to_user="bobby")  # los dos


def test_no_se_sobrescribe_un_paquete_existente(alice, coleccion, tmp_path):
    destino = tmp_path / "p.zip"
    destino.write_bytes(b"importante")
    with pytest.raises(ValueError):
        colecciones.export_collection(alice, coleccion[0], destino, password=EXPORT_PASSWORD)
    assert destino.read_bytes() == b"importante"


def test_no_se_exporta_una_coleccion_vacia_ni_ajena(alice, bob, coleccion, tmp_path):
    vacia = colecciones.create_collection(alice, "vacia")
    with pytest.raises(ManifestError):
        colecciones.export_collection(alice, vacia, tmp_path / "a.zip", password=EXPORT_PASSWORD)
    with pytest.raises(CollectionNotFoundError):
        colecciones.export_collection(bob, coleccion[0], tmp_path / "b.zip", password=EXPORT_PASSWORD)
    assert not (tmp_path / "a.zip").exists() and not (tmp_path / "b.zip").exists()


def test_exportar_una_imagen_que_no_es_de_la_coleccion(alice, coleccion, tmp_path):
    with pytest.raises(ImageNotFoundError):
        colecciones.export_collection(alice, coleccion[0], tmp_path / "p.zip",
                                      password=EXPORT_PASSWORD, image_ids=["no-existe"])


def test_si_cambia_un_fichero_durante_la_exportacion_se_aborta(alice, coleccion, tmp_path, monkeypatch):
    """El manifiesto firmado debe reflejar los ficheros reales: si no, no se crea el paquete."""
    cid, imagenes = coleccion
    original = colecciones.build_manifest

    def manipulado(*args, **kwargs):
        manifiesto = original(*args, **kwargs)
        ruta = colecciones.STORAGE_DIR / f"{imagenes[0][0]}.enc"
        ruta.write_bytes(ruta.read_bytes()[:-1] + b"\x00")
        return manifiesto

    monkeypatch.setattr(colecciones, "build_manifest", manipulado)
    with pytest.raises(ManifestError):
        colecciones.export_collection(alice, cid, tmp_path / "p.zip", password=EXPORT_PASSWORD)
    assert not (tmp_path / "p.zip").exists()


# exportación dirigida (RSA) 
def test_exportar_e_importar_dirigido(alice, bob, coleccion, tmp_path):
    cid, imagenes = coleccion
    paquete = colecciones.export_collection(alice, cid, tmp_path / "p.zip", to_user="bobby")
    nuevo = colecciones.import_collection(bob, paquete)       # sin contraseña
    importadas = {i["filename"]: i["id"] for i in colecciones.list_images(bob, nuevo)}
    for _, nombre, datos in imagenes:
        assert colecciones.read_image(bob, importadas[nombre]) == (nombre, datos)


def test_dirigido_solo_algunas_imagenes(alice, bob, coleccion, tmp_path):
    cid, imagenes = coleccion
    paquete = colecciones.export_collection(alice, cid, tmp_path / "p.zip",
                                            to_user="bobby", image_ids=[imagenes[1][0]])
    nuevo = colecciones.import_collection(bob, paquete)
    assert [i["filename"] for i in colecciones.list_images(bob, nuevo)] == ["monte.png"]


def test_dirigido_manifiesto_con_destinatario_y_sin_salt(alice, bob, coleccion, tmp_path):
    paquete = colecciones.export_collection(alice, coleccion[0], tmp_path / "p.zip", to_user="bobby")
    with zipfile.ZipFile(paquete) as z:
        manifiesto = json.loads(z.read(colecciones.MANIFEST_NAME))
    assert manifiesto["recipient_username"] == "bobby"
    assert "wrapped_export_key" in manifiesto and "kdf_salt" not in manifiesto


def test_dirigido_un_tercero_no_puede_importar(alice, bob, coleccion, tmp_path):
    carol = _usuario("carol")
    paquete = colecciones.export_collection(alice, coleccion[0], tmp_path / "p.zip", to_user="bobby")
    with pytest.raises(ManifestError):
        colecciones.import_collection(carol, paquete)
    assert colecciones.list_collections(carol) == []


def test_dirigido_el_remitente_tampoco_puede_importarlo(alice, bob, coleccion, tmp_path):
    """La export_key solo está cifrada para el destinatario."""
    paquete = colecciones.export_collection(alice, coleccion[0], tmp_path / "p.zip", to_user="bobby")
    with pytest.raises(ManifestError):
        colecciones.import_collection(alice, paquete)


def test_dirigido_a_un_usuario_que_no_existe(alice, coleccion, tmp_path):
    with pytest.raises(ManifestError):
        colecciones.export_collection(alice, coleccion[0], tmp_path / "p.zip", to_user="nadie")
    assert not (tmp_path / "p.zip").exists()


def test_dirigido_a_un_destinatario_con_certificado_revocado(entorno, alice, bob, coleccion, tmp_path):
    cert = pki.load_cert(bytes(db.get_user("bobby")["enc_cert"]))
    pki.revoke_cert(entorno["key"], entorno["cert"], entorno["crl"],
                    cert.serial_number, CA_PASSPHRASE)
    with pytest.raises(ManifestError):
        colecciones.export_collection(alice, coleccion[0], tmp_path / "p.zip", to_user="bobby")


def test_dirigido_clave_envuelta_cambiada(alice, bob, coleccion, tmp_path):
    """Si alguien cambia la clave envuelta en el manifiesto, la firma deja de valer."""
    paquete = colecciones.export_collection(alice, coleccion[0], tmp_path / "p.zip", to_user="bobby")
    with zipfile.ZipFile(paquete) as z:
        manifiesto = json.loads(z.read(colecciones.MANIFEST_NAME))
    manifiesto["recipient_username"] = "carol"
    alterado = _reescribir_zip(paquete, tmp_path / "x.zip",
                               cambios={colecciones.MANIFEST_NAME: json.dumps(manifiesto).encode()})
    with pytest.raises(ManifestError):
        colecciones.import_collection(bob, alterado)


# ataques al paquete
@pytest.fixture
def paquete(alice, coleccion, tmp_path):
    return colecciones.export_collection(alice, coleccion[0], tmp_path / "p.zip", password=EXPORT_PASSWORD)


def _importar_y_comprobar_rechazo(bob, ruta, esperado=ManifestError):
    with pytest.raises(esperado):
        colecciones.import_collection(bob, ruta, password=EXPORT_PASSWORD)
    assert colecciones.list_collections(bob) == [], "un paquete rechazado no deja colecciones"


def test_manifiesto_modificado(bob, paquete, tmp_path):
    with zipfile.ZipFile(paquete) as z:
        manifiesto = json.loads(z.read(colecciones.MANIFEST_NAME))
    manifiesto["collection_name"] = "otra-cosa"
    alterado = _reescribir_zip(paquete, tmp_path / "x.zip",
                               cambios={colecciones.MANIFEST_NAME: json.dumps(manifiesto).encode()})
    _importar_y_comprobar_rechazo(bob, alterado)


def test_firma_modificada(bob, paquete, tmp_path):
    with zipfile.ZipFile(paquete) as z:
        firma = bytearray(z.read(colecciones.SIGNATURE_NAME))
    firma[0] ^= 1
    alterado = _reescribir_zip(paquete, tmp_path / "x.zip",
                               cambios={colecciones.SIGNATURE_NAME: bytes(firma)})
    _importar_y_comprobar_rechazo(bob, alterado)


def test_imagen_modificada_dentro_del_paquete(bob, paquete, coleccion, tmp_path):
    nombre = f"images/{coleccion[1][0][0]}.enc"
    with zipfile.ZipFile(paquete) as z:
        datos = bytearray(z.read(nombre))
    datos[20] ^= 1
    alterado = _reescribir_zip(paquete, tmp_path / "x.zip", cambios={nombre: bytes(datos)})
    _importar_y_comprobar_rechazo(bob, alterado)


def test_falta_una_imagen_en_el_paquete(bob, paquete, coleccion, tmp_path):
    nombre = f"images/{coleccion[1][0][0]}.enc"
    alterado = _reescribir_zip(paquete, tmp_path / "x.zip", quitar=(nombre,))
    _importar_y_comprobar_rechazo(bob, alterado)


def test_falta_el_manifiesto_o_la_firma(bob, paquete, tmp_path):
    for faltante in (colecciones.MANIFEST_NAME, colecciones.SIGNATURE_NAME):
        alterado = _reescribir_zip(paquete, tmp_path / f"sin_{faltante}.zip", quitar=(faltante,))
        _importar_y_comprobar_rechazo(bob, alterado)


def test_fichero_que_no_es_un_zip(bob, tmp_path):
    falso = tmp_path / "falso.zip"
    falso.write_bytes(b"esto no es un zip")
    _importar_y_comprobar_rechazo(bob, falso)


def test_paquete_que_no_existe(bob, tmp_path):
    with pytest.raises(OSError):
        colecciones.import_collection(bob, tmp_path / "no-existe.zip", password=EXPORT_PASSWORD)


def test_manifiesto_con_basura(bob, paquete, tmp_path):
    alterado = _reescribir_zip(paquete, tmp_path / "x.zip",
                               cambios={colecciones.MANIFEST_NAME: b"no es json"})
    _importar_y_comprobar_rechazo(bob, alterado)


def test_suplantar_a_otro_remitente(alice, bob, coleccion, tmp_path):
    """Mallory firma con su clave un paquete que dice venir de alice: la clave se toma de la BD, no del paquete."""
    mallory = _usuario("mallory")
    cid_m = colecciones.create_collection(mallory, "falsa")
    colecciones.add_image(mallory, cid_m, "mala.png", _png())
    paquete_m = colecciones.export_collection(mallory, cid_m, tmp_path / "m.zip", password=EXPORT_PASSWORD)

    with zipfile.ZipFile(paquete_m) as z:
        manifiesto = json.loads(z.read(colecciones.MANIFEST_NAME))
    manifiesto["sender_id"] = alice.user_id
    manifiesto["sender_username"] = "alice"
    manifiesto_bytes = colecciones._canonical_json(manifiesto)
    firma = firmas.firmar_mensaje(
        mallory.sign_private_key, manifiesto_bytes,
        colecciones._manifest_context(alice.user_id, manifiesto["export_id"]))
    falso = _reescribir_zip(paquete_m, tmp_path / "x.zip",
                            cambios={colecciones.MANIFEST_NAME: manifiesto_bytes,
                                     colecciones.SIGNATURE_NAME: firma})
    _importar_y_comprobar_rechazo(bob, falso)


def test_remitente_desconocido(alice, bob, paquete, tmp_path):
    """El remitente del paquete no existe en la BD."""
    with zipfile.ZipFile(paquete) as z:
        manifiesto = json.loads(z.read(colecciones.MANIFEST_NAME))
    manifiesto["sender_username"] = "fantasma"
    alterado = _reescribir_zip(paquete, tmp_path / "x.zip",
                               cambios={colecciones.MANIFEST_NAME: json.dumps(manifiesto).encode()})
    _importar_y_comprobar_rechazo(bob, alterado)


def test_remitente_con_certificado_revocado(entorno, alice, bob, paquete):
    cert = pki.load_cert(bytes(db.get_user("alice")["sign_cert"]))
    pki.revoke_cert(entorno["key"], entorno["cert"], entorno["crl"],
                    cert.serial_number, CA_PASSPHRASE)
    _importar_y_comprobar_rechazo(bob, paquete)


def test_importar_con_la_crl_caducada(alice, bob, paquete, monkeypatch):
    """Si la CRL caduca, los paquetes se rechazan (fallo seguro) hasta renovarla."""
    ahora = pki._now
    monkeypatch.setattr(pki, "_now", lambda: ahora() + datetime.timedelta(days=pki.CRL_VALIDITY_DAYS + 1))
    _importar_y_comprobar_rechazo(bob, paquete)


def test_importar_con_otra_ca(entorno, alice, bob, paquete, tmp_path, monkeypatch):
    """Si la huella de la CA fijada no coincide con la del certificado de la CA, se rechaza."""
    monkeypatch.setattr(colecciones, "PICBOX_CA_FINGERPRINT", "00" * 32)
    _importar_y_comprobar_rechazo(bob, paquete)


def test_importar_dos_veces_el_mismo_paquete(alice, bob, paquete):
    """No hay protección contra repetición (limitación conocida): solo lo frena que el nombre de colección es único."""
    colecciones.import_collection(bob, paquete, password=EXPORT_PASSWORD)
    with pytest.raises(CollectionExistsError):
        colecciones.import_collection(bob, paquete, password=EXPORT_PASSWORD)
    colecciones.import_collection(bob, paquete, password=EXPORT_PASSWORD, new_name="copia")
    assert len(colecciones.list_collections(bob)) == 2


def test_rollback_si_falla_una_imagen_a_mitad(alice, bob, paquete, monkeypatch):
    """Si algo falla después de importar la primera imagen, no queda una colección a medias."""
    original = colecciones.add_image
    llamadas = []

    def falla_en_la_segunda(*args, **kwargs):
        llamadas.append(1)
        if len(llamadas) == 2:
            raise RuntimeError("fallo simulado")
        return original(*args, **kwargs)

    monkeypatch.setattr(colecciones, "add_image", falla_en_la_segunda)
    with pytest.raises(RuntimeError):
        colecciones.import_collection(bob, paquete, password=EXPORT_PASSWORD)
    assert colecciones.list_collections(bob) == []
    assert len(list(colecciones.STORAGE_DIR.glob("*.enc"))) == 2, "solo quedan los ficheros de alice"


def test_limite_de_imagenes_por_exportacion(alice, coleccion, tmp_path, monkeypatch):
    monkeypatch.setattr(colecciones, "MAX_EXPORT_IMAGES", 1)
    with pytest.raises(ManifestError):
        colecciones.export_collection(alice, coleccion[0], tmp_path / "p.zip", password=EXPORT_PASSWORD)


def test_tamaño_declarado_distinto_del_real(bob, paquete, tmp_path):
    """Un manifiesto que miente sobre el tamaño de una imagen (zip bomb) se rechaza sin leerla."""
    with zipfile.ZipFile(paquete) as z:
        manifiesto = json.loads(z.read(colecciones.MANIFEST_NAME))
    manifiesto["images"][0]["size"] += 1
    alterado = _reescribir_zip(paquete, tmp_path / "x.zip",
                               cambios={colecciones.MANIFEST_NAME: json.dumps(manifiesto).encode()})
    _importar_y_comprobar_rechazo(bob, alterado)  # falla la firma antes incluso de mirar el tamaño