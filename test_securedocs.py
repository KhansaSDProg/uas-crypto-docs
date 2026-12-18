import base64
import copy
from pathlib import Path

import pytest

from securedocs import (
    VerificationError,
    create_package,
    decrypt_package,
    generate_ed25519_keypair,
    load_public_key,
    sha256,
)


@pytest.fixture
def keys(tmp_path):
    private = tmp_path / "private.pem"
    public = tmp_path / "public.pem"
    generate_ed25519_keypair(private, public)
    return private, public


def test_encrypt_decrypt_round_trip(keys):
    private, public = keys
    plaintext = b"confidential UAS document"
    package = create_package(plaintext, bytes(range(32)), private, "sample.txt")
    assert decrypt_package(package, bytes(range(32)), load_public_key(public)) == plaintext


def test_wrong_aes_key_fails(keys):
    private, public = keys
    package = create_package(b"secret", bytes(range(32)), private, "sample.txt")
    with pytest.raises(VerificationError, match="AES-GCM authentication failed"):
        decrypt_package(package, bytes([255] * 32), load_public_key(public))


def test_ciphertext_byte_tampering_fails(keys):
    private, public = keys
    package = create_package(b"secret", bytes(range(32)), private, "sample.txt")
    tampered = copy.deepcopy(package)
    ciphertext = bytearray(base64.b64decode(tampered["ciphertext"]))
    ciphertext[0] ^= 1
    tampered["ciphertext"] = base64.b64encode(ciphertext).decode("ascii")
    with pytest.raises(VerificationError, match="Ed25519 signature verification failed"):
        decrypt_package(tampered, bytes(range(32)), load_public_key(public))


def test_signed_document_tampering_fails(keys):
    private, public = keys
    package = create_package(b"secret", bytes(range(32)), private, "sample.txt")
    tampered = copy.deepcopy(package)
    tampered["original_name"] = "forged.txt"
    with pytest.raises(VerificationError, match="Ed25519 signature verification failed"):
        decrypt_package(tampered, bytes(range(32)), load_public_key(public))


def test_impersonation_fails(keys, tmp_path):
    private, _ = keys
    package = create_package(b"secret", bytes(range(32)), private, "sample.txt")
    attacker_private = tmp_path / "attacker-private.pem"
    attacker_public = tmp_path / "attacker-public.pem"
    generate_ed25519_keypair(attacker_private, attacker_public)
    with pytest.raises(VerificationError, match="Ed25519 signature verification failed"):
        decrypt_package(package, bytes(range(32)), load_public_key(attacker_public))


def test_hash_recomputed_then_signature_still_fails(keys):
    private, public = keys
    package = create_package(b"original", bytes(range(32)), private, "sample.txt")
    modified_plaintext = b"modified"
    package["plaintext_sha256"] = sha256(modified_plaintext)
    with pytest.raises(VerificationError, match="Ed25519 signature verification failed"):
        decrypt_package(package, bytes(range(32)), load_public_key(public))
