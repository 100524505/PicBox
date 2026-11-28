# PicBox
## Inicialización de la PKI (una sola vez)

1. Generar la CA:
   python scripts/pki_init.py

2. Pegar el fingerprint que imprime en `config.py` (PICBOX_CA_FINGERPRINT)
   o exportarlo como variable de entorno.
   ### Configuración de PKI y variables de entorno
      Los archivos de la PKI se almacenan por defecto en `picbox-code/data/pki/` (`ca_key.pem`, `ca_cert.pem` y `crl.pem`). Antes de verificar certificados de remitentes al importar colecciones (`.zip`), debes configurar la huella de la CA en tu entorno:

      * `PICBOX_CA_FINGERPRINT`: huella SHA-256 en hexadecimal (minúsculas, sin separadores) de `picbox-code/data/pki/ca_cert.pem`. Si no está definida o no coincide con el certificado de la CA actual, la importación fallará con `ManifestError` (`Paquete de exportación no válido`).
      * `PICBOX_CA_PASSPHRASE`: contraseña de la clave privada de la CA para operaciones que requieran firmar con ella (como emitir o revocar certificados).

      #### Ejemplo en PowerShell (válido para la sesión actual)

      ```powershell
      $fp = python -c "from cryptography import x509; from cryptography.hazmat.primitives import hashes; from pathlib import Path; cert = x509.load_pem_x509_certificate(Path('picbox-code/data/pki/ca_cert.pem').read_bytes()); print(cert.fingerprint(hashes.SHA256()).hex())"
      $env:PICBOX_CA_FINGERPRINT =$fp

3. Para registrar usuarios, definir PICBOX_CA_PASSPHRASE:
   export PICBOX_CA_PASSPHRASE="tu-passphrase-de-la-ca"
   python -m picbox register alice
