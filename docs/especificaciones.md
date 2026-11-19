4 funciones obligatorias en PicBox (auth → login; cifrado → AES-256-GCM; HMAC → manifiesto; firma → manifiesto con ECDSA).

Tabla de decisiones criptográficas (algoritmo, modo, parámetros, justificación de una línea).

Jerarquía de claves (contraseña → KEK → master_key → DEK por colección).

Jerarquía PKI (root pinneada → intermediate → certs de usuario).

Los 3 ataques que vas a demostrar: swap de ciphertexts (AAD), manifiesto alterado (HMAC+firma), fuerza bruta offline (Argon2id).
