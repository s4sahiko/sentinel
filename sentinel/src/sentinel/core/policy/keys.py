"""Operator key: Ed25519, private half encrypted with scrypt + AES-GCM. Signatures over RFC 8785 JSON."""
import hashlib
import json
import os
from pathlib import Path

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

RAW = serialization.Encoding.Raw


def _kdf(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode())


def _write_new(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def setup(home: Path, passphrase: str) -> str:
    if len(passphrase) < 8:
        raise ValueError("passphrase must have at least 8 characters")
    folder = home / "keys"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    salt, nonce = os.urandom(16), os.urandom(12)
    blob = {"salt": salt.hex(), "nonce": nonce.hex(),
            "data": AESGCM(_kdf(passphrase, salt)).encrypt(nonce, raw, None).hex()}
    _write_new(folder / "operator.key", json.dumps(blob).encode())
    _write_new(folder / "operator.pub", key.public_key().public_bytes(RAW, serialization.PublicFormat.Raw))
    return fingerprint(home)


def fingerprint(home: Path) -> str:
    return hashlib.sha256((home / "keys" / "operator.pub").read_bytes()).hexdigest()[:32]


def unlock(home: Path, passphrase: str) -> Ed25519PrivateKey:
    blob = json.loads((home / "keys" / "operator.key").read_text())
    raw = AESGCM(_kdf(passphrase, bytes.fromhex(blob["salt"]))).decrypt(
        bytes.fromhex(blob["nonce"]), bytes.fromhex(blob["data"]), None)
    return Ed25519PrivateKey.from_private_bytes(raw)


def message(domain: str, payload: dict) -> bytes:
    return domain.encode() + b"\0" + rfc8785.dumps(payload)


def digest(value) -> str:
    return hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def sign(key: Ed25519PrivateKey, domain: str, payload: dict) -> str:
    return key.sign(message(domain, payload)).hex()


def verify(home: Path, domain: str, payload: dict, signature: str) -> bool:
    public = Ed25519PublicKey.from_public_bytes((home / "keys" / "operator.pub").read_bytes())
    try:
        public.verify(bytes.fromhex(signature), message(domain, payload))
        return True
    except (InvalidSignature, ValueError):
        return False
