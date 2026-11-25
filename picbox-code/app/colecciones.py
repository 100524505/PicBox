"""
El manifiesto es un diccionario con la información de una colección de imágenes en un momento (snapshot)
Se crea y firma el manifiesto cuando se va a exportar una imagen de manera que el receptor pueda comprobar la autenticidad
(si se firmase cada imagen indiv, repetirlas o borrar una no sería detectable)
Si cambia la colección, el manifiesto firmado sigue siendo válido para las imágenes exportadas previamente, pero no para la colección actual.

firma Ed25519
    │ cubre
    ▼
manifest (JSON canónico)
    │ contiene
    ▼
sha256_ciphertext de cada imagen
    │ coincide con
    ▼
fichero .enc en disco
    │ descifra a
    ▼
imagen original (verificada por el tag AEAD)

"""

