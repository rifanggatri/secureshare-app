# SecureShare

Aplikasi web multi-user untuk berbagi file terenkripsi. Proyek UAS Kriptografi, Teknik Informatika UDINUS. Jalur: implementasi kriptografi pada aplikasi.

**Tim CipherDuo**: Dafa Afriza H (A11.2024.15555), Rifangga Tri S (A11.2024.15560)

Prototipe antarmuka (Tugas 4): https://rifanggatri.github.io/secureshare-prototype/

## Skema kriptografi

| Kebutuhan             | Algoritma                                                                                               |
| --------------------- | ------------------------------------------------------------------------------------------------------- |
| Kerahasiaan isi file  | AES-256-GCM, kunci dan nonce 96-bit acak per file, metadata (pengirim, penerima, nama file) sebagai AAD |
| Distribusi kunci file | RSA-2048 OAEP (MGF1-SHA256) dengan kunci publik penerima                                                |
| Keaslian dan keutuhan | Tanda tangan RSA-PSS atas hash SHA-256 file asli                                                        |
| Password login        | bcrypt (cost 12)                                                                                        |
| Proteksi kunci privat | PBKDF2-HMAC-SHA256 600.000 iterasi → AES-256-GCM                                                        |

Semua algoritma memakai pustaka [cryptography](https://cryptography.io) dan [bcrypt](https://pypi.org/project/bcrypt/). Tidak ada algoritma yang ditulis ulang dari nol.

## Struktur

```
app.py                  rute Flask (login, kirim, buka file, admin) + perintah CLI
crypto_utils.py         seluruh fungsi kriptografi
db.py                   skema dan koneksi SQLite
templates/, static/     tampilan (dari prototipe Tugas 4)
tests/                  uji unit kriptografi + uji integrasi alur aplikasi
scripts/demo_before_after.py   demo data sebelum/sesudah diproses + skenario serangan + waktu proses
sample_data/            file data uji
```

## Kebutuhan perangkat

- Python 3.11 atau lebih baru (diuji pada Python 3.13)
- macOS, Windows, atau Linux
- Peramban modern (Chrome, Edge, Firefox, Safari)

## Langkah menjalankan

```bash
# 1. Ambil kode
git clone https://github.com/rifanggatri/secureshare-app.git
cd secureshare-app

# 2. Buat virtual environment
python -m venv .venv
# macOS/Linux:
source .venv/bin/activate
# Windows (PowerShell):
.venv\Scripts\Activate.ps1

# 3. Pasang dependensi
pip install -r requirements.txt

# 4. Siapkan SECRET_KEY (sekali saja)
#    salin .env.example menjadi .env, lalu isi nilainya dengan hasil perintah:
python -c "import secrets; print(secrets.token_hex(32))"

# 5. Siapkan basis data dan akun admin (password diketik saat diminta)
flask --app app init-db
flask --app app create-admin

# 6. Jalankan
flask --app app run
```

Buka http://127.0.0.1:5000, daftarkan minimal dua akun pengguna, lalu coba kirim dan buka file.

## Menjalankan dengan HTTPS (untuk demo)

```bash
# di .env: SECURESHARE_HTTPS=1
python run_https.py          # https://127.0.0.1:5000
python run_https.py --lan    # agar bisa diakses perangkat lain di jaringan yang sama
```

Sertifikat self-signed dibuat otomatis di `instance/` saat pertama dijalankan, sehingga browser menampilkan peringatan. Pilih "Advanced → Continue". Koneksi tetap terenkripsi TLS 1.3.

## Pengujian

```bash
python -m pytest -v                    # 15 uji: unit kriptografi + alur aplikasi
python scripts/demo_before_after.py    # bukti data sebelum/sesudah, serangan, dan waktu proses
```

## Catatan keamanan

- Repositori tidak berisi kunci, password, atau basis data asli. Folder `instance/` dan berkas `.env` diabaikan oleh `.gitignore`.
- Enkripsi dan dekripsi dilakukan di server saat file diunggah atau diunduh. Untuk demo di jaringan, jalankan dengan HTTPS.
- Kunci privat yang hilang tidak dapat dipulihkan. Lupa password berarti file lama tidak bisa dibuka.

## Sumber pihak ketiga

Flask (BSD-3-Clause), cryptography (Apache-2.0/BSD), bcrypt (Apache-2.0), python-dotenv (BSD-3-Clause), pytest (MIT).
