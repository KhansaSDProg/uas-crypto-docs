# Sistem Pengiriman Dokumen Aman

Implementasi UAS *Data Security and Integrity* untuk mengenkripsi, memberi sidik jari, menandatangani, dan memverifikasi dokumen.

## Teknologi

- Python 3.10+
- AES-256-GCM: kerahasiaan dan integritas ciphertext
- SHA-256: sidik jari plaintext
- Ed25519: autentikasi dan tanda tangan
- OpenPGP/GnuPG/Kleopatra: enkripsi laporan akhir untuk dosen

## Instalasi

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Menjalankan demo

```powershell
python demo.py
python -m pytest -q
jupyter notebook secure_document_demo.ipynb
```

Demo menghasilkan pasangan kunci Ed25519 di `.keys/`, paket JSON, kunci AES di memori, dan hasil lima skenario serangan. Jangan commit atau bagikan `.keys/`.

## Format paket

Paket JSON berisi nama asli, versi, nama algoritma, SHA-256 plaintext, nonce 12-byte, ciphertext AES-GCM, dan tanda tangan Ed25519. Urutan dipilih **encrypt -> hash -> sign**:

1. AES-GCM melindungi isi dan mendeteksi perubahan ciphertext.
2. SHA-256 menyediakan fingerprint yang dapat diperiksa.
3. Ed25519 menandatangani metadata kanonis yang memuat algoritma, hash, nonce, dan ciphertext sehingga verifikator dapat mengautentikasi pembuat paket.

Hasil payload AES-GCM meliputi ciphertext dan authentication tag 16-byte.

## Kunci

Kunci Ed25519 privat disimpan di `.keys/group_private.pem` dengan permission yang dibatasi. Kunci publik `.keys/group_public.pem` aman diunggah ke GitHub. AES key demo bersifat sekali pakai dan tidak disimpan. Dalam penggunaan nyata, AES key harus dipertukarkan atau dilindungi melalui mekanisme kunci yang aman terpisah.

## OpenPGP final report

Kunci dosen memiliki fingerprint:

```text
9427 8645 31E9 6A90 354F 8C54 1DBE 118E AB88 6731
```

Identity: `sabrina <sabrinaamelialevi@unesa.ac.id>`.

Gunakan Kleopatra atau GPG untuk mengimpor `kunci_publik_dosen_KID.asc`, lalu enkripsi laporan final kepada fingerprint tersebut:

```powershell
gpg --import kunci_publik_dosen_KID.asc
gpg --recipient "9427864531E96A90354F8C541DBE118EAB886731" --encrypt --trust-model always "REPORT.docx"
gpg --detach-sign "REPORT.docx"
```

GPG `--sign` membuat tanda tangan GPG; tanda tangan Ed25519 proyek tetap tersedia sebagai artefak terpisah. Jangan menukar kunci enkripsi dan tanda tangan.
