import base64
import os
from hashlib import pbkdf2_hmac
from cryptography.fernet import Fernet


def derive_key(master_password: str, salt: bytes) -> bytes:
    key = pbkdf2_hmac(
        'sha256',
        master_password.encode(),
        salt,
        200_000,
        dklen=32
    )
    return base64.urlsafe_b64encode(key)


def encrypt_password(password: str, fernet: Fernet) -> bytes:
    return fernet.encrypt(password.encode())


def decrypt_password(token: bytes, fernet: Fernet) -> str:
    return fernet.decrypt(token).decode()
