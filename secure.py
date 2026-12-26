"""Encryption used by both the app and the server."""
import base64
import ctypes
import datetime
import hashlib
import json
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def b64(data):
    return base64.b64encode(data).decode()


def unb64(text):
    return base64.b64decode(text)


def seal(key, data, context=b""):
    nonce = os.urandom(12)
    return b64(nonce + AESGCM(key).encrypt(nonce, data, context))


def unseal(key, text, context=b""):
    raw = unb64(text)
    return AESGCM(key).decrypt(raw[:12], raw[12:], context)


def password_keys(name, password):
    """Return (login secret, key that locks the private key)."""
    salt = hashlib.sha256(b"avgchat:" + name.casefold().encode()).digest()
    out = hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1,
                         maxmem=2**26, dklen=64)
    return b64(out[:32]), out[32:]


def new_private_key():
    return x25519.X25519PrivateKey.generate().private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption())


def public_key(private):
    key = x25519.X25519PrivateKey.from_private_bytes(private)
    return b64(key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def shared_key(private, their_public):
    secret = x25519.X25519PrivateKey.from_private_bytes(private).exchange(
        x25519.X25519PublicKey.from_public_bytes(unb64(their_public)))
    return HKDF(hashes.SHA256(), 32, None, b"avgchat-wrap").derive(secret)


def encrypt_for(private, members, context, data):
    """Encrypt once, then lock the key separately for each member."""
    key = os.urandom(32)
    return {"body": seal(key, data, context),
            "keys": {user: seal(shared_key(private, public), key, context)
                     for user, public in members.items()}}


def decrypt_from(private, my_id, sender_public, context, packet):
    wrap = shared_key(private, sender_public)
    key = unseal(wrap, packet["keys"][my_id], context)
    return unseal(key, packet["body"], context)


def make_certificate(cert_path, key_path):
    if cert_path.exists() and key_path.exists():
        return
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "AVG Chat")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .sign(key, hashes.SHA256()))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def protect(data, undo=False):
    """Lock saved logins to this Windows account (DPAPI)."""
    if os.name != "nt":
        return data

    class Blob(ctypes.Structure):
        _fields_ = [("size", ctypes.c_uint32),
                    ("data", ctypes.POINTER(ctypes.c_char))]

    buffer = ctypes.create_string_buffer(data, len(data))
    source = Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    result = Blob()
    crypt = ctypes.windll.crypt32
    function = crypt.CryptUnprotectData if undo else crypt.CryptProtectData
    if not function(ctypes.byref(source), None, None, None, None, 0,
                    ctypes.byref(result)):
        raise OSError("Windows could not protect the saved login.")
    output = ctypes.string_at(result.data, result.size)
    ctypes.windll.kernel32.LocalFree(result.data)
    return output
