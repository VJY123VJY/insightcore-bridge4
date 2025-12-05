import json, time, hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from base64 import b64encode

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def load_private_key(pem_bytes: bytes, password: bytes = None):
    return load_pem_private_key(pem_bytes, password)

def load_public_key(pem_bytes: bytes):
    return load_pem_public_key(pem_bytes)

def sign(private_key, message: bytes) -> bytes:
    return private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())

def verify(public_key, message: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:
        return False

def fingerprint(public_key_pem: bytes) -> str:
    # simple fingerprint: sha256 of pubkey pem, base16
    return sha256_hex(public_key_pem)
