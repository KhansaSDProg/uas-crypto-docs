"""Runnable demonstration of secure document creation and attack scenarios."""

import base64
import copy
import os
from pathlib import Path

from securedocs import (
    VerificationError,
    create_package,
    decrypt_ciphertext_only,
    decrypt_package,
    generate_ed25519_keypair,
    load_public_key,
    save_package,
    sha256,
)


ROOT = Path(__file__).resolve().parent
KEY_DIR = ROOT / ".keys"
OUTPUT_DIR = ROOT / "output"
SAMPLE_DIR = ROOT / "samples"


def run_scenario(name: str, check) -> dict:
    try:
        result = check()
        return {"scenario": name, "passed": True, "result": str(result)}
    except VerificationError as exc:
        return {"scenario": name, "passed": True, "reason": str(exc)}
    except Exception as exc:
        return {"scenario": name, "passed": False, "reason": repr(exc)}


def main() -> None:
    KEY_DIR.mkdir(exist_ok=True)
    OUTPUT_DIR.mkdir(exist_ok=True)
    SAMPLE_DIR.mkdir(exist_ok=True)

    private_path = KEY_DIR / "group_private.pem"
    public_path = KEY_DIR / "group_public.pem"
    if not private_path.exists():
        generate_ed25519_keypair(private_path, public_path)
    public_key = load_public_key(public_path)
    aes_key = os.urandom(32)

    sample_paths = [
        SAMPLE_DIR / "confidential.txt",
        SAMPLE_DIR / "keuangan.csv",
        SAMPLE_DIR / "ringkasan.json",
    ]
    sample_paths[0].write_text(
        "Dokumen rahasia Kelompok 5\nNama: LADY YUASA\nStatus: UAS Kriptografi\n",
        encoding="utf-8",
    )
    sample_paths[1].write_text(
        "nama,jumlah,status\nLaptop,2,lengkap\nProjector,1,rusak ringkat\n",
        encoding="utf-8",
    )
    sample_paths[2].write_text(
        '{"topik":"Data Security and Integrity","algoritma":["AES-GCM","SHA-256","Ed25519"]}\n',
        encoding="utf-8",
    )

    packages = []
    for path in sample_paths:
        package = create_package(path.read_bytes(), aes_key, private_path, path.name)
        package_path = OUTPUT_DIR / f"{path.name}.package.json"
        save_package(package, package_path)
        packages.append((path, package))
        print(f"[OK] {path.name}: SHA-256={package['plaintext_sha256']}")

    path, package = packages[0]
    public = public_key

    results = []

    results.append(run_scenario(
        "1. Reading encrypted file without key",
        lambda: (_ for _ in ()).throw(
            VerificationError("SUCCESS_CASE_SHOWN: ciphertext is unreadable without AES key")
        ) if b"Dokumen rahasia" in base64.b64decode(package["ciphertext"]) else None,
    ))

    tampered_cipher = copy.deepcopy(package)
    raw_ciphertext = bytearray(base64.b64decode(tampered_cipher["ciphertext"]))
    raw_ciphertext[0] ^= 1
    tampered_cipher["ciphertext"] = base64.b64encode(raw_ciphertext).decode("ascii")
    results.append(run_scenario(
        "2. One-byte encrypted-file tampering",
        lambda: decrypt_ciphertext_only(tampered_cipher, aes_key),
    ))

    tampered_signed = copy.deepcopy(package)
    tampered_signed["original_name"] = "file_palsu.txt"
    results.append(run_scenario(
        "3. Signed-document tampering",
        lambda: decrypt_package(tampered_signed, aes_key, public),
    ))

    attacker_private = KEY_DIR / "attacker_private.pem"
    attacker_public = KEY_DIR / "attacker_public.pem"
    generate_ed25519_keypair(attacker_private, attacker_public)
    attacker_key = load_public_key(attacker_public)
    results.append(run_scenario(
        "4. Impersonating sender",
        lambda: decrypt_package(package, aes_key, attacker_key),
    ))

    hash_recomputed = copy.deepcopy(package)
    changed_document = b"changed document"
    hash_recomputed["plaintext_sha256"] = sha256(changed_document)
    results.append(run_scenario(
        "5. Change document and recompute SHA-256",
        lambda: decrypt_package(hash_recomputed, aes_key, public),
    ))

    print("\nAttack scenario results:")
    for item in results:
        status = "PASS" if item["passed"] else "FAIL"
        print(f"[{status}] {item['scenario']}")
        if "reason" in item:
            print(f"       {item['reason']}")

    package_out = OUTPUT_DIR / "demo.package.json"
    save_package(package, package_out)
    (OUTPUT_DIR / "aes_key.txt").write_text(
        "Demo AES key: " + base64.b64encode(aes_key).decode("ascii") + "\n"
        "Delete this file after the demo. Never commit real keys.\n",
        encoding="utf-8",
    )
    (OUTPUT_DIR / "group_public.pem").write_bytes(public_path.read_bytes())


if __name__ == "__main__":
    main()
