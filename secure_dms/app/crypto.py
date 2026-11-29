"""All cryptography lives here, built only on the vetted `cryptography` and
`argon2-cffi` libraries. No algorithm is implemented by hand.

Primitives and why:
  * Argon2id (password -> verifier, and password -> KEK): memory-hard, resists GPU cracking.
  * AES-256-GCM: authenticated encryption = confidentiality + tamper detection in one step.
  * RSA-3072 / OAEP-SHA256: wraps per-document keys for each authorised user (enables sharing
    without the server ever storing a usable key in the clear).
  * SHA-256 / HMAC-SHA256: ciphertext fingerprints and audit-chain integrity.
"""
import os, hmac, hashlib
from argon2 import PasswordHasher
from argon2.low_level import hash_secret_raw, Type
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

_ph = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=2)
_DUMMY_HASH = _ph.hash("dummy-password-for-timing")
_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


class CryptoError(Exception):
    """Raised on any failed decryption / authentication. Deliberately uninformative."""


# ---------- passwords ----------
def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(stored_hash, pw: str) -> bool:
    """Same work factor even for unknown users (verifies against a dummy hash)."""
    try:
        _ph.verify(stored_hash or _DUMMY_HASH, pw)
        return stored_hash is not None
    except (VerifyMismatchError, InvalidHashError):
        return False


def derive_kek(pw: str, salt: bytes) -> bytes:
    """Password -> 256-bit key-encryption key. Separate salt from the login verifier,
    so the stored verifier cannot be used to derive the KEK."""
    return hash_secret_raw(pw.encode(), salt, time_cost=3, memory_cost=64 * 1024,
                           parallelism=2, hash_len=32, type=Type.ID)


# ---------- symmetric (AES-256-GCM) ----------
def new_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    nonce = os.urandom(12)                      # unique random nonce per encryption
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    try:
        return AESGCM(key).decrypt(blob[:12], blob[12:], aad)
    except (InvalidTag, ValueError):
        raise CryptoError("authentication failed")


# ---------- asymmetric (RSA) ----------
def generate_keypair(kek: bytes, aad: bytes):
    """Returns (public_der, encrypted_private_blob)."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    pub_der = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    priv_der = priv.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return pub_der, aead_encrypt(kek, priv_der, aad)


def unlock_private_key(kek: bytes, enc_blob: bytes, aad: bytes):
    der = aead_decrypt(kek, enc_blob, aad)
    return serialization.load_der_private_key(der, password=None)


def wrap_key(public_der: bytes, dek: bytes) -> bytes:
    return serialization.load_der_public_key(public_der).encrypt(dek, _OAEP)


def unwrap_key(private_key, wrapped: bytes) -> bytes:
    try:
        return private_key.decrypt(wrapped, _OAEP)
    except ValueError:
        raise CryptoError("unwrap failed")


# ---------- hashing ----------
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()
