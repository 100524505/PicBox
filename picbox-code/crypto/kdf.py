import os
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

SALT_LENGTH = 16  # Length of the salt in bytes
ARGON2_ITERATIONS = 3  # Number of iterations for the Argon2id algorithm
ARGON2_MEMORY_COST = 1024 * 64  # Memory cost parameter (in kibibytes)
ARGON2_LANES = 4  # Degree of parallelism
ARGON2_LENGTH = 32  # Desired length of the derived key in bytes

def gen_salt() -> bytes:
    """Generate a random salt for key derivation."""
    return os.urandom(SALT_LENGTH)

def kdf_argon2(password: bytes, salt: bytes) -> bytes:
    """
    Derive a key from the given password using Argon2id.

    :param password: The password to derive the key from.
    :param salt: A unique salt for this derivation.
    :return: The derived key as bytes.
    """
    kdf = Argon2id(
        iterations=ARGON2_ITERATIONS,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_LANES,
        length=ARGON2_LENGTH,
        salt=salt
    )
    return kdf.derive(password)