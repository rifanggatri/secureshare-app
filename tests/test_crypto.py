"""Uji unit modul kriptografi. Jalankan: python -m pytest -v"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import crypto_utils as cu  # noqa: E402

PW_A, PW_B = "uji-password-A", "uji-password-B"   # password data uji, bukan kredensial asli


@pytest.fixture(scope="module")
def keys():
    a_priv, a_pub = cu.generate_keypair()
    b_priv, b_pub = cu.generate_keypair()
    c_priv, c_pub = cu.generate_keypair()
    return {"a": (a_priv, a_pub), "b": (b_priv, b_pub), "c": (c_priv, c_pub)}


DATA = b"Laporan keuangan November: saldo kas Rp12.500.000 (data uji)."
AAD = cu.file_aad("alice", "bob", "laporan.txt")


def _send(keys, data=DATA, aad=AAD):
    return cu.encrypt_and_sign(data, keys["b"][1], keys["a"][0], aad)


def _open(keys, pkg, recipient="b", sender_pub=None, aad=AAD, ct=None, sig=None):
    return cu.decrypt_and_verify(ct or pkg.ciphertext, pkg.nonce, pkg.wrapped_key, sig or pkg.signature,
                                 keys[recipient][0], sender_pub or keys["a"][1], aad)


def test_roundtrip_menghasilkan_file_identik(keys):
    pkg = _send(keys)
    res = _open(keys, pkg)
    assert res.plaintext == DATA
    assert res.signature_valid is True


def test_ciphertext_tidak_memuat_plaintext(keys):
    pkg = _send(keys)
    assert DATA not in pkg.ciphertext
    assert b"Laporan" not in pkg.ciphertext


def test_file_sama_menghasilkan_ciphertext_berbeda(keys):
    p1, p2 = _send(keys), _send(keys)
    assert p1.ciphertext != p2.ciphertext and p1.nonce != p2.nonce


def test_ciphertext_diubah_satu_byte_terdeteksi(keys):
    pkg = _send(keys)
    tampered = bytearray(pkg.ciphertext)
    tampered[0] ^= 0x01
    with pytest.raises(cu.DecryptionError):
        _open(keys, pkg, ct=bytes(tampered))


def test_metadata_ditukar_terdeteksi(keys):
    pkg = _send(keys)
    with pytest.raises(cu.DecryptionError):
        _open(keys, pkg, aad=cu.file_aad("alice", "bob", "nama_lain.txt"))


def test_pengguna_lain_tidak_bisa_membuka(keys):
    pkg = _send(keys)
    with pytest.raises(cu.DecryptionError):
        _open(keys, pkg, recipient="c")


def test_tanda_tangan_palsu_tidak_valid(keys):
    # Penyerang C menandatangani file yang sama dengan kunci privatnya sendiri
    forged = cu.encrypt_and_sign(DATA, keys["b"][1], keys["c"][0], AAD)
    res = cu.decrypt_and_verify(forged.ciphertext, forged.nonce, forged.wrapped_key, forged.signature,
                                keys["b"][0], keys["a"][1], AAD)   # diverifikasi dengan kunci publik A
    assert res.plaintext == DATA
    assert res.signature_valid is False


def test_kunci_privat_tersimpan_terenkripsi_dan_bisa_dibuka(keys):
    prot = cu.protect_private_key(keys["a"][0], PW_A)
    assert b"PRIVATE KEY" not in prot["enc_private_key"]
    unlocked = cu.unlock_private_key(prot["enc_private_key"], prot["kdf_salt"], prot["key_nonce"], PW_A)
    assert unlocked.private_numbers() == keys["a"][0].private_numbers()


def test_password_salah_gagal_membuka_kunci_privat(keys):
    prot = cu.protect_private_key(keys["a"][0], PW_A)
    with pytest.raises(cu.DecryptionError):
        cu.unlock_private_key(prot["enc_private_key"], prot["kdf_salt"], prot["key_nonce"], PW_B)


def test_file_biner_1mb(keys):
    data = os.urandom(1024 * 1024)
    aad = cu.file_aad("alice", "bob", "acak.bin")
    pkg = cu.encrypt_and_sign(data, keys["b"][1], keys["a"][0], aad)
    assert _open(keys, pkg, aad=aad).plaintext == data
