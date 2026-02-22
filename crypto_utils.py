from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import hashlib
import os
import hmac


def sha256(data: bytes) -> bytes:
    """
    Returns raw 32-byte SHA256 digest.
    Input must be bytes.
    """
    return hashlib.sha256(data).digest()


def derive_password_hash(password: str, salt: bytes, iterations: int = 100000) -> bytes:
    """
    Derives password hash using PBKDF2-HMAC-SHA256.
    Returns 32-byte hash.
    """
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, iterations)


def generate_salt() -> bytes:
    """
    Generates random 16-byte salt for password hashing.
    """
    return os.urandom(16)


def secure_compare(a: bytes, b: bytes) -> bool:
    """
    Constant-time comparison to prevent timing attacks.
    """
    return hmac.compare_digest(a, b)


def generate_ecc_keypair():
    """
    Generates ECC private/public keypair using SECP256R1.
    """
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    return private_key, public_key


def derive_shared_key(private_key, peer_public_key) -> bytes:
    """
    Performs ECDH and derives a 32-byte session key using HKDF.
    Returns raw bytes (not hex).
    """
    shared_secret = private_key.exchange(ec.ECDH(), peer_public_key)

    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'auth-session',
    ).derive(shared_secret)

    return derived_key  # return raw bytes


def generate_nonce() -> bytes:
    """
    Returns 16 random bytes.
    """
    return os.urandom(16)