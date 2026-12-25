"""Uji integrasi alur utama aplikasi (registrasi → kirim → buka → admin)."""
import io
import os
import sys

import bcrypt
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as appmod  # noqa: E402
from db import get_db, init_db  # noqa: E402

SECRET_TEXT = b"Isi rahasia data uji: nilai akhir kriptografi = A"


@pytest.fixture()
def client(tmp_path):
    appmod.app.config.update(TESTING=True, CSRF_ENABLED=False)
    appmod.app.instance_path = str(tmp_path)
    with appmod.app.app_context():
        init_db()
        get_db().execute("INSERT INTO users (username, full_name, role, password_hash) VALUES (?,?,?,?)",
                         ("admin", "Administrator", "admin", bcrypt.hashpw(b"admin-uji-123", bcrypt.gensalt(4))))
        get_db().commit()
    return appmod.app.test_client()


def register(c, u, pw):
    return c.post("/register", data={"full_name": u.title(), "username": u, "password": pw, "confirm": pw})


def uid(u):
    with appmod.app.app_context():
        return get_db().execute("SELECT id FROM users WHERE username=?", (u,)).fetchone()[0]


def login(c, u, pw):
    return c.post("/", data={"username": u, "password": pw})


def test_alur_utama_end_to_end(client):
    register(client, "alice", "alice-uji-123")
    register(client, "bob", "bob-uji-1234")
    register(client, "carol", "carol-uji-123")

    login(client, "alice", "alice-uji-123")
    r = client.post("/send", data={"recipient": uid("bob"), "password": "alice-uji-123", "note": "uji",
                                   "file": (io.BytesIO(SECRET_TEXT), "rahasia.txt")},
                    content_type="multipart/form-data", follow_redirects=True)
    assert b"terkirim" in r.data
    client.get("/logout")

    # Data di basis data tidak memuat plaintext
    with appmod.app.app_context():
        row = get_db().execute("SELECT ciphertext FROM files WHERE id=1").fetchone()
        assert SECRET_TEXT not in row["ciphertext"]

    # Carol bukan penerima → 403
    login(client, "carol", "carol-uji-123")
    assert client.get("/file/1").status_code == 403
    client.get("/logout")

    # Bob dengan password salah → gagal; password benar → valid & bisa unduh
    login(client, "bob", "bob-uji-1234")
    r = client.post("/file/1", data={"password": "salah-total", "action": "verify"})
    assert "Password salah".encode() in r.data
    r = client.post("/file/1", data={"password": "bob-uji-1234", "action": "verify"})
    assert "File asli dan utuh".encode() in r.data
    r = client.post("/file/1", data={"password": "bob-uji-1234", "action": "download"})
    assert r.data == SECRET_TEXT
    client.get("/logout")

    # Admin hanya melihat ciphertext, dan tidak bisa membuka halaman file pengguna
    login(client, "admin", "admin-uji-123")
    r = client.get("/admin/storage")
    assert r.status_code == 200 and SECRET_TEXT not in r.data
    assert client.get("/file/1").status_code == 403


def test_ciphertext_diubah_di_database_terdeteksi(client):
    register(client, "alice", "alice-uji-123")
    register(client, "bob", "bob-uji-1234")
    login(client, "alice", "alice-uji-123")
    client.post("/send", data={"recipient": uid("bob"), "password": "alice-uji-123",
                               "file": (io.BytesIO(SECRET_TEXT), "rahasia.txt")},
                content_type="multipart/form-data")
    client.get("/logout")
    with appmod.app.app_context():
        ct = bytearray(get_db().execute("SELECT ciphertext FROM files WHERE id=1").fetchone()[0])
        ct[5] ^= 0xFF
        get_db().execute("UPDATE files SET ciphertext=? WHERE id=1", (bytes(ct),))
        get_db().commit()
    login(client, "bob", "bob-uji-1234")
    r = client.post("/file/1", data={"password": "bob-uji-1234", "action": "verify"})
    assert "telah diubah".encode() in r.data


def test_login_dikunci_setelah_5_kali_gagal(client):
    register(client, "alice", "alice-uji-123")
    for _ in range(5):
        login(client, "alice", "tebakan")
    r = login(client, "alice", "alice-uji-123")
    assert r.status_code == 429


def test_ganti_password_file_lama_tetap_bisa_dibuka(client):
    register(client, "alice", "alice-uji-123")
    register(client, "bob", "bob-uji-1234")
    login(client, "alice", "alice-uji-123")
    client.post("/send", data={"recipient": uid("bob"), "password": "alice-uji-123",
                               "file": (io.BytesIO(SECRET_TEXT), "rahasia.txt")},
                content_type="multipart/form-data")
    client.get("/logout")
    login(client, "bob", "bob-uji-1234")
    r = client.post("/keys/password", data={"old_password": "tebakan-salah", "new_password": "bob-baru-5678",
                                             "confirm_password": "bob-baru-5678"}, follow_redirects=True)
    assert "Password lama salah".encode() in r.data
    r = client.post("/keys/password", data={"old_password": "bob-uji-1234", "new_password": "bob-baru-5678",
                                             "confirm_password": "bob-baru-5678"}, follow_redirects=True)
    assert "Password diganti".encode() in r.data
    # password lama tidak lagi membuka kunci privat, password baru membuka file lama
    r = client.post("/file/1", data={"password": "bob-uji-1234", "action": "verify"})
    assert "Password salah".encode() in r.data
    r = client.post("/file/1", data={"password": "bob-baru-5678", "action": "download"})
    assert r.data == SECRET_TEXT
    client.get("/logout")
    assert login(client, "bob", "bob-uji-1234").status_code == 200   # login lama ditolak (tetap di halaman login)
    assert login(client, "bob", "bob-baru-5678").status_code == 302  # login baru berhasil (redirect)


def test_form_tanpa_token_csrf_ditolak(client):
    import re
    appmod.app.config["CSRF_ENABLED"] = True
    try:
        # Tanpa token → 400
        assert client.post("/", data={"username": "x", "password": "y"}).status_code == 400
        # Dengan token dari halaman → diproses normal (login gagal biasa, bukan 400)
        page = client.get("/").data.decode()
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        r = client.post("/", data={"username": "x", "password": "y", "csrf_token": token})
        assert r.status_code == 200
        # Token palsu → 400
        assert client.post("/", data={"username": "x", "password": "y", "csrf_token": "palsu"}).status_code == 400
    finally:
        appmod.app.config["CSRF_ENABLED"] = False
