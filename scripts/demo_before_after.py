"""
Demo data sebelum & sesudah diproses (untuk bukti laporan).

Jalankan dari folder proyek:  python scripts/demo_before_after.py
Semua kunci dibangkitkan sementara di memori dan tidak disimpan; kunci privat tidak dicetak.
"""
import base64
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import crypto_utils as cu  # noqa: E402

SAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "sample_data", "contoh_dokumen.txt")


def line(t=""):
    print(t)


def main():
    data = open(SAMPLE, "rb").read()
    a_priv, a_pub = cu.generate_keypair()   # pengirim (data uji)
    b_priv, b_pub = cu.generate_keypair()   # penerima (data uji)
    c_priv, _ = cu.generate_keypair()       # pengguna lain
    aad = cu.file_aad("dafa", "rifangga", "contoh_dokumen.txt")

    line("=== 1. SEBELUM: file asli ===")
    line(data.decode())
    line(f"Ukuran          : {len(data)} byte")
    line(f"SHA-256         : {cu.sha256(data).hex()}")

    pkg = cu.encrypt_and_sign(data, b_pub, a_priv, aad)
    line("\n=== 2. SESUDAH: yang disimpan di basis data ===")
    line(f"ciphertext      : {pkg.ciphertext[:48].hex()}… ({len(pkg.ciphertext)} byte, termasuk tag GCM 16 byte)")
    line(f"nonce (96-bit)  : {pkg.nonce.hex()}")
    line(f"wrapped_key     : {base64.b64encode(pkg.wrapped_key).decode()[:64]}… ({len(pkg.wrapped_key)} byte)")
    line(f"signature       : {base64.b64encode(pkg.signature).decode()[:64]}… ({len(pkg.signature)} byte)")
    line(f"Plaintext ada di ciphertext? {data[:20] in pkg.ciphertext}")

    res = cu.decrypt_and_verify(pkg.ciphertext, pkg.nonce, pkg.wrapped_key, pkg.signature, b_priv, a_pub, aad)
    line("\n=== 3. DIBUKA PENERIMA ===")
    line(f"Identik dengan file asli : {res.plaintext == data}")
    line(f"Tanda tangan valid       : {res.signature_valid}")

    line("\n=== 4. SKENARIO SERANGAN ===")
    bad = bytearray(pkg.ciphertext); bad[0] ^= 1
    for label, fn in [
        ("Ciphertext diubah 1 byte", lambda: cu.decrypt_and_verify(bytes(bad), pkg.nonce, pkg.wrapped_key, pkg.signature, b_priv, a_pub, aad)),
        ("Dibuka pengguna lain    ", lambda: cu.decrypt_and_verify(pkg.ciphertext, pkg.nonce, pkg.wrapped_key, pkg.signature, c_priv, a_pub, aad)),
        ("Nama file ditukar (AAD) ", lambda: cu.decrypt_and_verify(pkg.ciphertext, pkg.nonce, pkg.wrapped_key, pkg.signature, b_priv, a_pub, cu.file_aad("dafa", "rifangga", "lain.txt"))),
    ]:
        try:
            fn(); line(f"{label}: TIDAK terdeteksi (!)")
        except cu.DecryptionError as e:
            line(f"{label}: ditolak → {e}")
    forged = cu.encrypt_and_sign(data, b_pub, c_priv, aad)
    r = cu.decrypt_and_verify(forged.ciphertext, forged.nonce, forged.wrapped_key, forged.signature, b_priv, a_pub, aad)
    line(f"Tanda tangan dipalsukan : signature_valid = {r.signature_valid}")
    prot = cu.protect_private_key(b_priv, "password-uji-benar")
    try:
        cu.unlock_private_key(prot["enc_private_key"], prot["kdf_salt"], prot["key_nonce"], "password-uji-salah")
    except cu.DecryptionError as e:
        line(f"Password salah          : ditolak → {e}")

    line("\n=== 5. WAKTU PROSES (rata-rata 3 kali) ===")
    line(f"{'Ukuran':>8} | {'Enkripsi+TTD':>13} | {'Dekripsi+Verif':>14}")
    for mb in (1, 10, 50):
        blob = os.urandom(mb * 1024 * 1024)
        te = td = 0.0
        for _ in range(3):
            t0 = time.perf_counter(); p = cu.encrypt_and_sign(blob, b_pub, a_priv, aad); te += time.perf_counter() - t0
            t0 = time.perf_counter(); cu.decrypt_and_verify(p.ciphertext, p.nonce, p.wrapped_key, p.signature, b_priv, a_pub, aad); td += time.perf_counter() - t0
        line(f"{mb:>5} MB | {te/3:>11.3f} s | {td/3:>12.3f} s")
    t0 = time.perf_counter(); cu.protect_private_key(b_priv, "x"); t = time.perf_counter() - t0
    line(f"PBKDF2 600.000 iterasi + AES-GCM kunci privat: {t:.3f} s")


if __name__ == "__main__":
    main()
