# PicBox

Aplicación de línea de comandos en Python para guardar imágenes **cifradas** en
colecciones privadas y compartirlas mediante paquetes `.zip` **firmados** y
cifrados, con verificación automática del remitente frente a una CA propia.

Cubre los cuatro bloques obligatorios del enunciado: registro y autenticación de
usuarios, cifrado/descifrado con cifrado autenticado, integridad de los datos y
firma digital con PKI (certificados X.509 y CRL).

## Requisitos e instalación

* Python 3.10 o superior (probado con 3.14).
* Windows, Linux o macOS.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1          # Linux/macOS: source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Las dependencias criptográficas se detallan en [requirements.txt](requirements.txt)
(`cryptography` aporta AES-256-GCM, RSA-OAEP, Ed25519, Argon2id y X.509).

## Puesta en marcha (solo la primera vez)

### 1. Crear la CA

```powershell
python picbox-code/scripts/pki_init.py
```

Pide una passphrase (mínimo 15 caracteres) y crea `picbox-code/data/pki/` con
`ca_key.pem` (clave privada cifrada), `ca_cert.pem` y `crl.pem` (CRL vacía).
Al terminar imprime el fingerprint SHA-256 de la CA.

Existe una alternativa equivalente desde la propia CLI:

```powershell
python -m picbox-code.app.cli pki-init
```

### 2. Configurar las variables de entorno

`picbox-code/config.py` lee estas variables **al importar**, así que deben estar
definidas antes de lanzar cada comando:

| Variable | Para qué sirve |
| --- | --- |
| `PICBOX_CA_FINGERPRINT` | Huella SHA-256 de `ca_cert.pem` (minúsculas, sin separadores). Se usa para fijar la CA al verificar certificados. Si falta o no coincide, importar un paquete falla. |
| `PICBOX_CA_PASSPHRASE` | Passphrase de la clave privada de la CA. Necesaria para registrar usuarios y para `revoke`/`crl-refresh`. |

En PowerShell (sesión actual):

```powershell
$fp = python -c "from cryptography import x509; from cryptography.hazmat.primitives import hashes; from pathlib import Path; print(x509.load_pem_x509_certificate(Path('picbox-code/data/pki/ca_cert.pem').read_bytes()).fingerprint(hashes.SHA256()).hex())"
$env:PICBOX_CA_FINGERPRINT = $fp
$env:PICBOX_CA_PASSPHRASE  = "tu-passphrase-de-la-ca"
```

En Linux/macOS:

```bash
export PICBOX_CA_FINGERPRINT=$(python -c "from cryptography import x509; from cryptography.hazmat.primitives import hashes; from pathlib import Path; print(x509.load_pem_x509_certificate(Path('picbox-code/data/pki/ca_cert.pem').read_bytes()).fingerprint(hashes.SHA256()).hex())")
export PICBOX_CA_PASSPHRASE="tu-passphrase-de-la-ca"
```

También se pueden escribir directamente en `picbox-code/config.py`
(`PICBOX_CA_FINGERPRINT` y `PICBOX_CA_PASSPHRASE`), sin publicar ese fichero.

### 3. Registrar el primer usuario

```powershell
python -m picbox-code.app.cli register alice
```

## Comandos

Todos los comandos se lanzan **desde la raíz del repositorio** con la forma:

```powershell
python -m picbox-code.app.cli [opciones globales] <comando> [opciones]
```

* `-h`, `--help`: ayuda general o de un comando concreto.
* `-v`, `--verbose`: activa el log DEBUG (hay que ponerlo **antes** del comando).
* `-u`, `--user`: usuario de la sesión (si se omite, se pregunta por consola).
* Las contraseñas se piden por consola con `getpass`; no se pasan por línea de
  comandos ni quedan en el historial.
* La ayuda de cada comando está disponible con `... <comando> -h`.

### Cuentas

| Comando | Qué hace | Ejemplo |
| --- | --- | --- |
| `register <usuario>` | Registra un usuario: deriva la contraseña con Argon2id, genera sus claves y emite sus certificados de firma (Ed25519) y de cifrado (RSA-2048). | `python -m picbox-code.app.cli register alice` |
| `login [-u <usuario>]` | Comprueba las credenciales. | `python -m picbox-code.app.cli login -u alice` |

### PKI

| Comando | Qué hace | Ejemplo |
| --- | --- | --- |
| `pki-init` | Genera la CA, su certificado y una CRL vacía (falla si ya existe). | `python -m picbox-code.app.cli pki-init` |
| `revoke <serie> [--reason <motivo>]` | Añade un certificado a la CRL y la vuelve a firmar. Motivos: `clave_comprometida`, `sustituido`, `cese`, `sin_especificar`. | `python -m picbox-code.app.cli revoke 0x75bcd15 --reason clave_comprometida` |
| `crl-refresh` | Renueva la CRL (mismas revocaciones, nuevas fechas). | `python -m picbox-code.app.cli crl-refresh` |

`revoke` necesita la **serie** del certificado. Se puede consultar la de cada
usuario registrado con:

```powershell
@'
import sqlite3
from cryptography import x509
db = sqlite3.connect("picbox-code/picbox.db")
for username, sign, enc in db.execute("SELECT username, sign_cert, enc_cert FROM users"):
    print(username, "firma:", x509.load_pem_x509_certificate(sign).serial_number,
          "cifrado:", x509.load_pem_x509_certificate(enc).serial_number)
'@ | python -
```

### Colecciones

| Comando | Qué hace | Ejemplo |
| --- | --- | --- |
| `collection-create <nombre>` | Crea una colección y muestra su identificador. | `python -m picbox-code.app.cli collection-create -u alice vacaciones` |
| `collection-list` | Lista tus colecciones (ID, nombre, nº de imágenes). | `python -m picbox-code.app.cli collection-list -u alice` |
| `collection-delete <id>` | Borra una colección, sus imágenes y sus ficheros cifrados. | `python -m picbox-code.app.cli collection-delete -u alice <id-coleccion>` |

### Imágenes

| Comando | Qué hace | Ejemplo |
| --- | --- | --- |
| `image-add <id-coleccion> <fichero>` | Comprueba el tipo real de la imagen (PNG, JPEG, GIF o WebP), la cifra con AES-256-GCM y la guarda. | `python -m picbox-code.app.cli image-add -u alice <id-coleccion> foto.png` |
| `image-list <id-coleccion>` | Lista las imágenes con su nombre descifrado y tamaño. | `python -m picbox-code.app.cli image-list -u alice <id-coleccion>` |
| `image-show <id-imagen> [--out <fichero>]` | Descifra una imagen a disco (por defecto, con su nombre original). | `python -m picbox-code.app.cli image-show -u alice <id-imagen> --out copia.png` |
| `image-delete <id-imagen>` | Elimina una imagen y su fichero cifrado. | `python -m picbox-code.app.cli image-delete -u alice <id-imagen>` |

### Compartir colecciones

| Comando | Qué hace | Ejemplo |
| --- | --- | --- |
| `export <id-coleccion> <paquete.zip> [--password <clave>] [--to-user <usuario>]` | Genera un ZIP firmado con el manifiesto de la colección. Sin opciones pide una contraseña de exportación (mínimo 12 caracteres); con `--to-user` cifra la clave de exportación con la clave pública RSA del destinatario. | `python -m picbox-code.app.cli export -u alice <id-coleccion> paquete.zip --password "..."` (o `--to-user bob`) |
| `import <paquete.zip> [--password <clave>] [--name <nombre>]` | Verifica la firma y los certificados del remitente, descifra y crea una colección nueva. Sin `--password` intenta primero el modo dirigido y, si el paquete la necesita, la pide. | `python -m picbox-code.app.cli import -u bob paquete.zip --password "..." --name de-alice` |

Ejemplo completo de intercambio con contraseña:

```powershell
# Alice exporta
python -m picbox-code.app.cli export -u alice <id-coleccion> paquete.zip --password "Exportacion-Larga-2026"

# Bob importa (la colección se crea a su nombre y se re-cifra con sus claves)
python -m picbox-code.app.cli import -u bob paquete.zip --password "Exportacion-Larga-2026" --name de-alice
```

Ejemplo de intercambio dirigido (sin contraseña compartida):

```powershell
python -m picbox-code.app.cli export -u alice <id-coleccion> paquete.zip --to-user bob
python -m picbox-code.app.cli import -u bob paquete.zip --name de-alice
```

El paquete contiene `manifest.json` (firmado con Ed25519), `manifest.sig` y los
ficheros `images/<id>.enc`; la importación falla si se modifica cualquier byte,
si falta una imagen, si el remitente no está registrado o su certificado está
revocado o caducado, y si la CA no coincide con `PICBOX_CA_FINGERPRINT`.

## Reglas y límites

* Usuario: 3–32 caracteres, `a-z`, `0-9`, `.`, `_`, `-`; se normaliza a minúsculas.
* Contraseña: 15–64 caracteres; no puede contener el usuario, las palabras
  `password`, `contraseña`, `contrasena`, `admin` o `picbox`, ni secuencias de 4
  dígitos (`1234`, `4321`). Cinco intentos fallidos bloquean la cuenta 5 minutos.
* Contraseña de exportación: mínimo 12 caracteres.
* Imagen: máximo 20 MiB y hasta 1000 imágenes por exportación.
* Base de datos, imágenes cifradas y PKI: `picbox-code/picbox.db`,
  `picbox-code/data/images/` y `picbox-code/data/pki/` (ignorados por git).

## Pruebas

```powershell
python -m pytest picbox-code/tests -q
```

La suite incluye pruebas positivas y negativas: ciphertext/tag/manifiesto/firma
manipulados, contraseñas incorrectas, credenciales inválidas, cuentas
bloqueadas, certificados caducados o revocados, CRL caducada, paquetes que no
son ZIP y suplantación del remitente.

## Estructura del proyecto

```
picbox-code/
├── app/            # lógica de aplicación (auth, colecciones, claves, BD, CLI)
├── crypto/         # AES-GCM, Argon2id, Ed25519, RSA-OAEP y PKI/X.509
├── scripts/        # pki_init.py (creación de la CA)
├── tests/          # suite de pytest
├── config.py       # huella y passphrase de la CA (desde el entorno)
└── data/           # PKI e imágenes cifradas (generados, no versionados)
```

## Notas de mantenimiento

* La CRL caduca a los 30 días: ejecuta `crl-refresh` periódicamente para que las
  importaciones sigan siendo válidas.
* Los certificados de usuario valen 365 días; pasado ese plazo sus paquetes se
  rechazan.
* No se deben versionar `data/pki/`, `picbox.db` ni los `.zip` exportados: el
  `.gitignore` ya los excluye.
