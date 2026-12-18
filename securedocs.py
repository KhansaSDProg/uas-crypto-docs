"""Secure document package implementation using AES-GCM, SHA-256, and Ed25519."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class VerificationError(Exception):
    """Raised when a package or signature cannot be verified."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate_ed25519_keypair(private_path: str | Path, public_path: str | Path) -> tuple[bytes, bytes]:
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    Path(private_path).write_bytes(private_pem)
    Path(public_path).write_bytes(public_pem)
    return private_pem, public_pem


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("Private key must be Ed25519")
    return key


def load_public_key(path: str | Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("Public key must be Ed25519")
    return key


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(value: Any, field: str) -> bytes:
    if not isinstance(value, str):
        raise VerificationError(f"Invalid package: {field} must be base64 text")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:
        raise VerificationError(f"Invalid package: {field} is not valid base64") from exc


def canonical_signed_fields(package: dict[str, Any]) -> bytes:
    required = ("version", "algorithm", "original_name", "plaintext_sha256", "nonce", "ciphertext")
    missing = [field for field in required if field not in package]
    if missing:
        raise VerificationError(f"Invalid package: missing fields: {', '.join(missing)}")
    fields = {field: package[field] for field in required}
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def create_package(
    plaintext: bytes,
    aes_key: bytes,
    private_key_path: str | Path,
    original_name: str,
) -> dict[str, Any]:
    if len(aes_key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")

    nonce_bytes = __import__("os").urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce_bytes, plaintext, original_name.encode("utf-8"))

    package = {
        "version": 1,
        "algorithm": {"encryption": "AES-256-GCM", "hash": "SHA-256", "signature": "Ed25519"},
        "original_name": original_name,
        "plaintext_sha256": sha256(plaintext),
        "nonce": _b64e(nonce_bytes),
        "ciphertext": _b64e(ciphertext),
    }
    private_key = load_private_key(private_key_path)
    package["signature"] = _b64e(private_key.sign(canonical_signed_fields(package)))
    return package


def save_package(package: dict[str, Any], path: str | Path) -> None:
    Path(path).write_text(json.dumps(package, indent=2, ensure_ascii=False), encoding="utf-8")


def load_package(path: str | Path) -> dict[str, Any]:
    try:
        package = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VerificationError(f"Invalid package: cannot read JSON: {exc}") from exc
    if not isinstance(package, dict):
        raise VerificationError("Invalid package: JSON root must be an object")
    return package


def verify_package_signature(package: dict[str, Any], public_key: Ed25519PublicKey) -> None:
    signature = _b64d(package.get("signature"), "signature")
    try:
        public_key.verify(signature, canonical_signed_fields(package))
    except InvalidSignature as exc:
        raise VerificationError("INVALID_SIGNATURE: Ed25519 signature verification failed") from exc


def decrypt_package(package: dict[str, Any], aes_key: bytes, public_key: Ed25519PublicKey) -> bytes:
    verify_package_signature(package, public_key)
    nonce = _b64d(package["nonce"], "nonce")
    ciphertext = _b64d(package["ciphertext"], "ciphertext")
    if len(nonce) != 12:
        raise VerificationError("Invalid package: nonce must be 12 bytes")
    if len(aes_key) not in (16, 24, 32):
        raise VerificationError("INVALID_KEY: AES key length must be 16, 24, or 32 bytes")

    original_name = package.get("original_name")
    if not isinstance(original_name, str):
        raise VerificationError("Invalid package: original_name must be text")
    try:
        plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, original_name.encode("utf-8"))
    except InvalidTag as exc:
        raise VerificationError("INTEGRITY_FAILURE: AES-GCM authentication failed") from exc
    if sha256(plaintext) != package.get("plaintext_sha256"):
        raise VerificationError("INTEGRITY_FAILURE: SHA-256 fingerprint mismatch")
    return plaintext


def decrypt_ciphertext_only(package: dict[str, Any], aes_key: bytes) -> bytes:
    """Decrypt without signature verification for demonstrating AES-GCM tamper detection."""
    nonce = _b64d(package["nonce"], "nonce")
    ciphertext = _b64d(package["ciphertext"], "ciphertext")
    original_name = package["original_name"]
    if len(nonce) != 12:
        raise VerificationError("Invalid package: nonce must be 12 bytes")
    try:
        return AESGCM(aes_key).decrypt(nonce, ciphertext, original_name.encode("utf-8"))
    except InvalidTag as exc:
        raise VerificationError("INTEGRITY_FAILURE: AES-GCM authentication failed") from exc
