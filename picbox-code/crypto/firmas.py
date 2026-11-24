"""
Utilizamos Ed25519 porque es más rápido que ECDSA y no depende de la aleatoriedad del nonce (lo genera)

"""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
