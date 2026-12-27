"""Encryption helpers for AVG Chat. Keep this file next to the .pyw app.
The server never needs it."""
import base64
import ctypes
import hashlib
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (X25519PrivateKey,
                                                              X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def b64(data):
    return base64.urlsafe_b64encode(data).decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def password_keys(name, password):
    """Return (login secret for the server, key that locks the private key)."""
    salt = b"avgchat:" + name.strip().casefold().encode()
    both = hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1,
                          maxmem=64 * 1024 * 1024, dklen=64)
    return b64(both[:32]), both[32:]


def new_private_key():
    return X25519PrivateKey.generate().private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption())


def public_key(private):
    key = X25519PrivateKey.from_private_bytes(private).public_key()
    return b64(key.public_bytes(serialization.Encoding.Raw,
                                serialization.PublicFormat.Raw))


def seal(key, data):
    nonce = os.urandom(12)
    return b64(nonce + AESGCM(key).encrypt(nonce, data, None))


def unseal(key, text):
    raw = unb64(text)
    return AESGCM(key).decrypt(raw[:12], raw[12:], None)


def _pair_key(private, public, context):
    shared = X25519PrivateKey.from_private_bytes(private).exchange(
        X25519PublicKey.from_public_bytes(unb64(public)))
    return HKDF(hashes.SHA256(), 32, None, b"avgchat-v1|" + context).derive(shared)


def encrypt_for(private, member_keys, context, data):
    """Encrypt once, then wrap the message key for each member."""
    key, nonce = os.urandom(32), os.urandom(12)
    body = AESGCM(key).encrypt(nonce, data, context)
    bound = context + hashlib.sha256(nonce + body).digest()
    keys = {}
    for user, public in member_keys.items():
        wrap_nonce = os.urandom(12)
        wrapped = AESGCM(_pair_key(private, public, context)).encrypt(wrap_nonce, key, bound)
        keys[user] = b64(wrap_nonce + wrapped)
    return {"n": b64(nonce), "d": b64(body), "k": keys}


def decrypt_from(private, my_id, sender_public, context, packet):
    nonce, body = unb64(packet["n"]), unb64(packet["d"])
    wrapped = unb64(packet["k"][my_id])
    bound = context + hashlib.sha256(nonce + body).digest()
    key = AESGCM(_pair_key(private, sender_public, context)).decrypt(
        wrapped[:12], wrapped[12:], bound)
    return AESGCM(key).decrypt(nonce, body, context)


class _Blob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.POINTER(ctypes.c_char))]


def protect(data, undo=False):
    """Lock or unlock bytes with your Windows account (DPAPI)."""
    crypt32 = ctypes.windll.crypt32
    buffer = ctypes.create_string_buffer(data, len(data))
    source = _Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    result = _Blob()
    function = crypt32.CryptUnprotectData if undo else crypt32.CryptProtectData
    if not function(ctypes.byref(source), None, None, None, None, 0, ctypes.byref(result)):
        raise OSError("Windows could not protect the saved login.")
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        free = ctypes.windll.kernel32.LocalFree
        free.argtypes = [ctypes.c_void_p]
        free(result.data)
