# PicBox
## Inicialización de la PKI (una sola vez)

1. Generar la CA:
   python scripts/pki_init.py

2. Pegar el fingerprint que imprime en `config.py` (PICBOX_CA_FINGERPRINT)
   o exportarlo como variable de entorno.

3. Para registrar usuarios, definir PICBOX_CA_PASSPHRASE:
   export PICBOX_CA_PASSPHRASE="tu-passphrase-de-la-ca"
   python -m picbox register alice
