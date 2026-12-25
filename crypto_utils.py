"""
crypto_utils.py — modul kriptografi SecureShare.

Skema:
  * Kunci pengguna     : RSA-2048 (e = 65537)
  * Proteksi kunci privat: PBKDF2-HMAC-SHA256 (600.000 iterasi) -> kunci 256-bit -> AES-256-GCM
  * Enkripsi file      : AES-256-GCM, kunci & nonce acak per file
  * Pembungkus kunci   : RSA-OAEP (MGF1-SHA256) dengan kunci publik penerima
  * Tanda tangan       : RSA-PSS atas hash SHA-256 dari file asli

Pustaka: cryptography (https://cryptography.io). Algoritma tidak ditulis ulang dari nol.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

RSA_BITS = 2048
PBKDF2_ITERATIONS = 600_000
SALT_LEN = 16
NONCE_LEN = 12            # 96-bit, rekomendasi NIST SP 800-38D untuk GCM
AES_KEY_LEN = 32          # 256-bit
PRIVKEY_AAD = b"secureshare:private-key:v1"


class DecryptionError(Exception):
    """Kunci salah atau data telah diubah (tag GCM / OAEP tidak cocok)."""


# --------------------------------------------------------------------------
# Kunci RSA pengguna
# --------------------------------------------------------------------------
def generate_keypair() -> tuple[rsa.RSAPrivateKey, bytes]:
    """Bangkitkan pasangan kunci RSA. Mengembalikan (kunci_privat, public_key_pem)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_key, public_pem


def load_public_key(pem: bytes) -> rsa.RSAPublicKey:
    return serialization.load_pem_public_key(pem)


def fingerprint(public_pem: bytes) -> str:
    """Sidik jari SHA-256 dari kunci publik (format DER), ditampilkan ke pengguna."""
    der = load_public_key(public_pem).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    h = hashlib.sha256(der).hexdigest()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def _derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=AES_KEY_LEN, salt=salt,
                     iterations=PBKDF2_ITERATIONS)
    return kdf.derive(password.encode("utf-8"))


def protect_private_key(private_key: rsa.RSAPrivateKey, password: str) -> dict:
    """Enkripsi kunci privat dengan kunci turunan password. Hasil aman disimpan di DB."""
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    der = private_key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    ct = AESGCM(_derive_key(password, salt)).encrypt(nonce, der, PRIVKEY_AAD)
    return {"enc_private_key": ct, "kdf_salt": salt, "key_nonce": nonce}


def unlock_private_key(enc_private_key: bytes, kdf_salt: bytes, key_nonce: bytes,
                       password: str) -> rsa.RSAPrivateKey:
    """Buka kunci privat. Password salah -> DecryptionError."""
    try:
        der = AESGCM(_derive_key(password, kdf_salt)).decrypt(key_nonce, enc_private_key,
                                                              PRIVKEY_AAD)
    except InvalidTag as exc:
        raise DecryptionError("Password salah: kunci privat tidak dapat dibuka.") from exc
    return serialization.load_der_private_key(der, password=None)


# --------------------------------------------------------------------------
# Enkripsi hybrid + tanda tangan
# --------------------------------------------------------------------------
_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def file_aad(sender: str, recipient: str, filename: str) -> bytes:
    """Associated data: mengikat ciphertext ke pengirim, penerima, dan nama file."""
    return f"secureshare:file:v1|{sender}|{recipient}|{filename}".encode("utf-8")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


@dataclass
class EncryptedPackage:
    ciphertext: bytes
    nonce: bytes
    wrapped_key: bytes
    signature: bytes
    plaintext_sha256: str


def encrypt_and_sign(data: bytes, recipient_public_pem: bytes,
                     sender_private_key: rsa.RSAPrivateKey, aad: bytes) -> EncryptedPackage:
    # 1) Tanda tangan: hash SHA-256 file asli, lalu ditandatangani RSA-PSS
    digest = sha256(data)
    signature = sender_private_key.sign(digest, _PSS, utils.Prehashed(hashes.SHA256()))
    # 2) Enkripsi file dengan AES-256-GCM (kunci & nonce acak sekali pakai)
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(aes_key).encrypt(nonce, data, aad)
    # 3) Bungkus kunci AES dengan kunci publik penerima (RSA-OAEP)
    wrapped_key = load_public_key(recipient_public_pem).encrypt(aes_key, _OAEP)
    return EncryptedPackage(ciphertext, nonce, wrapped_key, signature, digest.hex())


@dataclass
class OpenResult:
    plaintext: bytes
    signature_valid: bool
    plaintext_sha256: str


def decrypt_and_verify(pkg_ciphertext: bytes, pkg_nonce: bytes, pkg_wrapped_key: bytes,
                       pkg_signature: bytes, recipient_private_key: rsa.RSAPrivateKey,
                       sender_public_pem: bytes, aad: bytes) -> OpenResult:
    """Buka kunci AES, dekripsi file, lalu verifikasi tanda tangan pengirim.

    DecryptionError dilempar bila kunci AES tidak bisa dibuka (bukan penerima yang sah)
    atau tag GCM tidak cocok (ciphertext/metadata diubah).
    """
    try:
        aes_key = recipient_private_key.decrypt(pkg_wrapped_key, _OAEP)
    except ValueError as exc:
        raise DecryptionError("Kunci file tidak dapat dibuka dengan kunci privat ini.") from exc
    try:
        plaintext = AESGCM(aes_key).decrypt(pkg_nonce, pkg_ciphertext, aad)
    except InvalidTag as exc:
        raise DecryptionError("Ciphertext atau metadata file telah diubah (tag GCM tidak cocok).") from exc

    digest = sha256(plaintext)
    try:
        load_public_key(sender_public_pem).verify(pkg_signature, digest, _PSS,
                                                  utils.Prehashed(hashes.SHA256()))
        valid = True
    except InvalidSignature:
        valid = False
    return OpenResult(plaintext, valid, digest.hex())
