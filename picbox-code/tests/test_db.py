from contextlib import closing

import pytest

from picbox.app import db
from picbox.app.exceptions import CollectionExistsError, UserExistsError


@pytest.fixture
def db_path(tmp_path):
    """Base de datos temporal, no toca la real."""
    path = tmp_path / "test.db"
    db.init_db(path)
    return path


def _crear_usuario(db_path, user_id="u1", username="user1"):
    db.create_user(
        user_id=user_id, username=username,
        salt_auth=b"a" * 16, auth_hash=b"h" * 32, salt_kek=b"k" * 16,
        sign_public_key=b"s" * 32, sign_private_key_enc=b"sp" * 20,
        enc_public_key=b"e" * 50, enc_private_key_enc=b"ep" * 20,
        sign_cert=b"cert-firma", enc_cert=b"cert-cifrado",
        db_path=db_path)
    return user_id


def _crear_imagen(db_path, image_id, collection_id, owner_id, created_at=1.0):
    db.insert_image(image_id, collection_id, owner_id, b"nombre-cifrado", 10,
                    "ab" * 32, b"clave-envuelta", f"{image_id}.enc",
                    created_at, db_path)


# usuarios
def test_init_db_se_puede_repetir(db_path):
    db.init_db(db_path)  # no debe fallar ni borrar nada
    _crear_usuario(db_path)
    db.init_db(db_path)
    assert db.get_user("user1", db_path) is not None, "init_db no debe borrar los datos existentes"


def test_usuario_guardado_se_lee_igual(db_path):
    _crear_usuario(db_path)
    user = db.get_user("user1", db_path)
    assert bytes(user["auth_hash"]) == b"h" * 32, "Los bytes deben guardarse sin cambios"
    assert bytes(user["sign_cert"]) == b"cert-firma", "Los certificados deben guardarse sin cambios"
    assert user["failed_attempts"] == 0 and user["locked_until"] == 0, "Una cuenta nueva no tiene fallos ni bloqueo"


def test_usuario_inexistente(db_path):
    assert db.get_user("nadie", db_path) is None


def test_usuario_repetido_se_rechaza(db_path):
    _crear_usuario(db_path)
    with pytest.raises(UserExistsError):
        _crear_usuario(db_path, user_id="u2")  # mismo nombre, otro id


def test_consulta_con_inyeccion_sql_no_funciona(db_path):
    _crear_usuario(db_path)
    assert db.get_user("user1' OR '1'='1", db_path) is None, \
        "El nombre se pasa como parámetro, no se interpreta como SQL"


# intentos fallidos
def test_el_bloqueo_solo_se_activa_al_llegar_al_maximo(db_path):
    uid = _crear_usuario(db_path)
    for _ in range(2):
        db.record_failed_attempt(uid, 3, 999.0, db_path)
    user = db.get_user("user1", db_path)
    assert user["failed_attempts"] == 2 and user["locked_until"] == 0, "Con 2 de 3 fallos aún no hay bloqueo"
    db.record_failed_attempt(uid, 3, 999.0, db_path)
    assert db.get_user("user1", db_path)["locked_until"] == 999.0, "Al llegar al máximo se fija el bloqueo"


def test_reset_de_intentos_desbloquea(db_path):
    uid = _crear_usuario(db_path)
    for _ in range(3):
        db.record_failed_attempt(uid, 3, 999.0, db_path)
    db.reset_failed_attempts(uid, db_path)
    user = db.get_user("user1", db_path)
    assert user["failed_attempts"] == 0 and user["locked_until"] == 0, "Reset debe poner a cero fallos y bloqueo"


# colecciones 
def test_crear_y_leer_coleccion(db_path):
    uid = _crear_usuario(db_path)
    db.create_collection("c1", uid, "vacaciones", 1.0, db_path)
    assert db.get_collection("c1", uid, db_path)["name_enc"] == "vacaciones"


def test_nombre_de_coleccion_repetido_para_el_mismo_usuario(db_path):
    uid = _crear_usuario(db_path)
    db.create_collection("c1", uid, "vacaciones", 1.0, db_path)
    with pytest.raises(CollectionExistsError):
        db.create_collection("c2", uid, "vacaciones", 2.0, db_path)


def test_dos_usuarios_pueden_usar_el_mismo_nombre_de_coleccion(db_path):
    u1 = _crear_usuario(db_path)
    u2 = _crear_usuario(db_path, "u2", "user2")
    db.create_collection("c1", u1, "vacaciones", 1.0, db_path)
    db.create_collection("c2", u2, "vacaciones", 1.0, db_path)  # no lanza nada


def test_una_coleccion_ajena_no_se_ve(db_path):
    u1 = _crear_usuario(db_path)
    u2 = _crear_usuario(db_path, "u2", "user2")
    db.create_collection("c1", u1, "privada", 1.0, db_path)
    assert db.get_collection("c1", u2, db_path) is None, "Otro usuario no debe poder leer la colección"
    assert db.list_collections_by_owner(u2, db_path) == [], "Otro usuario no debe verla en su lista"


def test_las_colecciones_salen_ordenadas_por_fecha(db_path):
    uid = _crear_usuario(db_path)
    db.create_collection("c2", uid, "segunda", 2.0, db_path)
    db.create_collection("c1", uid, "primera", 1.0, db_path)
    nombres = [c["name_enc"] for c in db.list_collections_by_owner(uid, db_path)]
    assert nombres == ["primera", "segunda"]


def test_borrar_coleccion_borra_sus_imagenes_y_devuelve_las_rutas(db_path):
    uid = _crear_usuario(db_path)
    db.create_collection("c1", uid, "x", 1.0, db_path)
    _crear_imagen(db_path, "i1", "c1", uid)
    _crear_imagen(db_path, "i2", "c1", uid)
    rutas = db.delete_collection("c1", uid, db_path)
    assert sorted(rutas) == ["i1.enc", "i2.enc"], "Debe devolver los ficheros para que quien llama los borre"
    assert db.get_image("i1", uid, db_path) is None, "Las imágenes deben borrarse con la colección"


def test_no_se_puede_borrar_una_coleccion_ajena(db_path):
    u1 = _crear_usuario(db_path)
    u2 = _crear_usuario(db_path, "u2", "user2")
    db.create_collection("c1", u1, "x", 1.0, db_path)
    _crear_imagen(db_path, "i1", "c1", u1)
    assert db.delete_collection("c1", u2, db_path) == [], "No debe devolver ni borrar nada"
    assert db.get_collection("c1", u1, db_path) is not None, "La colección debe seguir existiendo"
    assert db.get_image("i1", u1, db_path) is not None


# imágenes
def test_imagen_en_coleccion_inexistente_se_rechaza(db_path):
    uid = _crear_usuario(db_path)
    with pytest.raises(ValueError):
        _crear_imagen(db_path, "i1", "no-existe", uid)


def test_imagen_con_id_repetido_se_rechaza(db_path):
    uid = _crear_usuario(db_path)
    db.create_collection("c1", uid, "x", 1.0, db_path)
    _crear_imagen(db_path, "i1", "c1", uid)
    with pytest.raises(ValueError):
        _crear_imagen(db_path, "i1", "c1", uid)


def test_una_imagen_ajena_no_se_ve(db_path):
    u1 = _crear_usuario(db_path)
    u2 = _crear_usuario(db_path, "u2", "user2")
    db.create_collection("c1", u1, "x", 1.0, db_path)
    _crear_imagen(db_path, "i1", "c1", u1)
    assert db.get_image("i1", u2, db_path) is None, "Otro usuario no debe poder leer la imagen"


def test_las_imagenes_salen_siempre_en_el_mismo_orden(db_path):
    uid = _crear_usuario(db_path)
    db.create_collection("c1", uid, "x", 1.0, db_path)
    _crear_imagen(db_path, "b", "c1", uid, created_at=5.0)
    _crear_imagen(db_path, "a", "c1", uid, created_at=5.0)  # misma fecha: desempata el id
    _crear_imagen(db_path, "c", "c1", uid, created_at=1.0)
    ids = [i["id"] for i in db.list_images_by_collection("c1", db_path)]
    assert ids == ["c", "a", "b"], "El orden debe ser estable (el manifiesto firmado depende de ello)"


def test_borrar_imagen_devuelve_su_ruta(db_path):
    uid = _crear_usuario(db_path)
    db.create_collection("c1", uid, "x", 1.0, db_path)
    _crear_imagen(db_path, "i1", "c1", uid)
    assert db.delete_image("i1", uid, db_path) == "i1.enc"
    assert db.get_image("i1", uid, db_path) is None
    assert db.delete_image("i1", uid, db_path) is None, "Borrar algo que ya no existe devuelve None"


def test_no_se_puede_borrar_una_imagen_ajena(db_path):
    u1 = _crear_usuario(db_path)
    u2 = _crear_usuario(db_path, "u2", "user2")
    db.create_collection("c1", u1, "x", 1.0, db_path)
    _crear_imagen(db_path, "i1", "c1", u1)
    assert db.delete_image("i1", u2, db_path) is None
    assert db.get_image("i1", u1, db_path) is not None, "La imagen debe seguir existiendo"


# borrado en cascada 
def test_borrar_un_usuario_borra_sus_colecciones_e_imagenes(db_path):
    uid = _crear_usuario(db_path)
    db.create_collection("c1", uid, "x", 1.0, db_path)
    _crear_imagen(db_path, "i1", "c1", uid)
    with closing(db.get_connection(db_path)) as connection:
        with connection:
            connection.execute("DELETE FROM users WHERE id = ?", (uid,))
    assert db.get_collection("c1", uid, db_path) is None, "La colección debe borrarse con su usuario"
    assert db.get_image("i1", uid, db_path) is None, "La imagen debe borrarse con su usuario"