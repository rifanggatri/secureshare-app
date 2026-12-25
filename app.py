"""
app.py — aplikasi web SecureShare (Flask).

Jalankan:  flask --app app init-db
           flask --app app create-admin
           flask --app app run --debug
"""
import hmac
import io
import os
import secrets
from functools import wraps

import bcrypt
import click
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)

import crypto_utils as cu
from db import close_db, get_db, init_db

MAX_FILE_MB = 50
LOGIN_MAX_FAIL = 5
LOGIN_LOCK_MINUTES = 5
BCRYPT_ROUNDS = 12

app = Flask(__name__, instance_relative_config=True)
# SECRET_KEY dibaca dari variabel lingkungan; tidak pernah ditulis di kode/repo.
app.config["SECRET_KEY"] = os.environ.get("SECURESHARE_SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_MB * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# Saat dijalankan dengan HTTPS (SECURESHARE_HTTPS=1 di .env), cookie sesi hanya dikirim lewat HTTPS.
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SECURESHARE_HTTPS") == "1"
app.config["CSRF_ENABLED"] = True
app.teardown_appcontext(close_db)


# --------------------------------------------------------------------------
# Utilitas
# --------------------------------------------------------------------------
def log(action, detail, result, user=None, username=None):
    u = user or g.get("user")
    get_db().execute(
        "INSERT INTO logs (user_id, username, action, detail, result, ip_address) VALUES (?,?,?,?,?,?)",
        (u["id"] if u else None, username or (u["username"] if u else None), action, detail,
         result, request.remote_addr),
    )
    get_db().commit()


@app.before_request
def load_user():
    g.user = None
    uid = session.get("uid")
    if uid:
        g.user = get_db().execute("SELECT * FROM users WHERE id=? AND is_active=1", (uid,)).fetchone()
        if g.user is None:
            session.clear()


def login_required(role=None):
    def deco(view):
        @wraps(view)
        def wrapped(*a, **kw):
            if g.user is None:
                return redirect(url_for("login"))
            if role and g.user["role"] != role:
                abort(403)
            return view(*a, **kw)
        return wrapped
    return deco


# --------------------------------------------------------------------------
# Proteksi CSRF
# --------------------------------------------------------------------------
def csrf_token():
    """Token acak per sesi; disisipkan sebagai input tersembunyi di setiap form."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


@app.before_request
def check_csrf():
    if request.method == "POST" and app.config["CSRF_ENABLED"]:
        sent = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not expected or not hmac.compare_digest(sent, expected):
            abort(400)


@app.template_filter("size")
def human_size(n):
    for unit in ("B", "KB", "MB"):
        if n < 1024 or unit == "MB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


@app.template_filter("hexpreview")
def hex_preview(b, n=24):
    return (b[:n].hex() + "…") if b else "—"


@app.context_processor
def inject():
    return {"me": g.get("user"), "csrf_token": csrf_token}


# --------------------------------------------------------------------------
# Autentikasi
# --------------------------------------------------------------------------
@app.route("/", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("admin_users" if g.user["role"] == "admin" else "dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        fails = get_db().execute(
            "SELECT COUNT(*) FROM logs WHERE action='Login' AND result='Gagal' AND username=? "
            "AND created_at >= datetime('now','localtime',?)",
            (username, f"-{LOGIN_LOCK_MINUTES} minutes"),
        ).fetchone()[0]
        if fails >= LOGIN_MAX_FAIL:
            flash(f"Terlalu banyak percobaan gagal. Coba lagi dalam {LOGIN_LOCK_MINUTES} menit.", "bad")
            return render_template("login.html"), 429
        user = get_db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and user["is_active"] and bcrypt.checkpw(password.encode(), user["password_hash"]):
            session.clear()
            session["uid"] = user["id"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            log("Login", "berhasil masuk", "Sukses", user=user)
            return redirect(url_for("admin_users" if user["role"] == "admin" else "dashboard"))
        log("Login", "username atau password salah", "Gagal", username=username or "(kosong)")
        flash("Username atau password salah, atau akun nonaktif.", "bad")
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        error = None
        if not full_name or not username.isalnum():
            error = "Nama wajib diisi dan username hanya boleh huruf/angka."
        elif len(password) < 8:
            error = "Password minimal 8 karakter."
        elif password != confirm:
            error = "Konfirmasi password tidak sama."
        elif get_db().execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            error = "Username sudah dipakai."
        if error:
            flash(error, "bad")
            return render_template("register.html")

        pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=BCRYPT_ROUNDS))
        priv, pub_pem = cu.generate_keypair()
        prot = cu.protect_private_key(priv, password)
        cur = get_db().execute(
            "INSERT INTO users (username, full_name, role, password_hash, public_key_pem, "
            "enc_private_key, kdf_salt, key_nonce) VALUES (?,?,?,?,?,?,?,?)",
            (username, full_name, "user", pw_hash, pub_pem, prot["enc_private_key"],
             prot["kdf_salt"], prot["key_nonce"]),
        )
        get_db().commit()
        user = get_db().execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone()
        log("Registrasi", "akun dibuat, kunci RSA-2048 dibangkitkan", "Sukses", user=user)
        flash("Akun dibuat. Pasangan kunci RSA dibangkitkan dan kunci privat disimpan terenkripsi. Silakan masuk.", "ok")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/logout")
def logout():
    if g.user:
        log("Logout", "keluar", "Sukses")
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------------------------------
# Pengguna
# --------------------------------------------------------------------------
@app.route("/dashboard")
@login_required("user")
def dashboard():
    db = get_db()
    unread = db.execute("SELECT COUNT(*) FROM files WHERE recipient_id=? AND opened_at IS NULL", (g.user["id"],)).fetchone()[0]
    sent = db.execute("SELECT COUNT(*) FROM files WHERE sender_id=?", (g.user["id"],)).fetchone()[0]
    recent = db.execute(
        "SELECT f.*, u.username AS sender FROM files f JOIN users u ON u.id=f.sender_id "
        "WHERE recipient_id=? ORDER BY f.id DESC LIMIT 5", (g.user["id"],)).fetchall()
    return render_template("dashboard.html", unread=unread, sent=sent, recent=recent)


@app.route("/send", methods=["GET", "POST"])
@login_required("user")
def send():
    db = get_db()
    recipients = db.execute(
        "SELECT id, username, full_name FROM users WHERE role='user' AND is_active=1 AND id!=? ORDER BY username",
        (g.user["id"],)).fetchall()
    if request.method == "POST":
        rid = request.form.get("recipient", type=int)
        up = request.files.get("file")
        password = request.form.get("password", "")
        note = request.form.get("note", "").strip()[:200]
        recipient = db.execute("SELECT * FROM users WHERE id=? AND id!=? AND role='user' AND is_active=1", (rid, g.user["id"])).fetchone()
        if not recipient or not up or not up.filename:
            flash("Pilih penerima dan file terlebih dahulu.", "bad")
            return render_template("send.html", recipients=recipients)
        try:
            sender_priv = cu.unlock_private_key(g.user["enc_private_key"], g.user["kdf_salt"],
                                                g.user["key_nonce"], password)
        except cu.DecryptionError as e:
            log("Kirim file", f"ke {recipient['username']}: password salah", "Gagal")
            flash(str(e), "bad")
            return render_template("send.html", recipients=recipients)

        data = up.read()
        filename = os.path.basename(up.filename)
        aad = cu.file_aad(g.user["username"], recipient["username"], filename)
        pkg = cu.encrypt_and_sign(data, recipient["public_key_pem"], sender_priv, aad)
        del data, sender_priv
        cur = db.execute(
            "INSERT INTO files (sender_id, recipient_id, filename, size, ciphertext, wrapped_key, nonce, signature, note) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (g.user["id"], recipient["id"], filename, len(pkg.ciphertext) - 16, pkg.ciphertext,
             pkg.wrapped_key, pkg.nonce, pkg.signature, note))
        db.commit()
        log("Kirim file", f"file #{cur.lastrowid} → {recipient['username']}", "Sukses")
        flash(f"{filename} terkirim ke {recipient['username']}. AES-256-GCM · kunci dibungkus RSA-OAEP · "
              f"tanda tangan RSA-PSS (SHA-256: {pkg.plaintext_sha256[:16]}…).", "ok")
        return redirect(url_for("sent"))
    return render_template("send.html", recipients=recipients)


@app.route("/inbox")
@login_required("user")
def inbox():
    rows = get_db().execute(
        "SELECT f.id, f.filename, f.size, f.created_at, f.opened_at, u.username AS sender "
        "FROM files f JOIN users u ON u.id=f.sender_id WHERE recipient_id=? ORDER BY f.id DESC",
        (g.user["id"],)).fetchall()
    return render_template("inbox.html", rows=rows)


@app.route("/sent")
@login_required("user")
def sent():
    rows = get_db().execute(
        "SELECT f.id, f.filename, f.size, f.created_at, f.opened_at, u.username AS recipient "
        "FROM files f JOIN users u ON u.id=f.recipient_id WHERE sender_id=? ORDER BY f.id DESC",
        (g.user["id"],)).fetchall()
    return render_template("sent.html", rows=rows)


def _load_file_for_me(fid):
    row = get_db().execute(
        "SELECT f.*, s.username AS sender, s.full_name AS sender_name, s.public_key_pem AS sender_pub, "
        "r.username AS recipient FROM files f JOIN users s ON s.id=f.sender_id JOIN users r ON r.id=f.recipient_id "
        "WHERE f.id=?", (fid,)).fetchone()
    if row is None:
        abort(404)
    if row["recipient_id"] != g.user["id"]:
        log("Buka file", f"file #{fid}: bukan penerima", "Ditolak")
        abort(403)
    return row


@app.route("/file/<int:fid>", methods=["GET", "POST"])
@login_required("user")
def file_detail(fid):
    f = _load_file_for_me(fid)
    result = None
    if request.method == "POST":
        password = request.form.get("password", "")
        action = request.form.get("action", "verify")
        try:
            my_priv = cu.unlock_private_key(g.user["enc_private_key"], g.user["kdf_salt"],
                                            g.user["key_nonce"], password)
            res = cu.decrypt_and_verify(f["ciphertext"], f["nonce"], f["wrapped_key"], f["signature"],
                                        my_priv, f["sender_pub"],
                                        cu.file_aad(f["sender"], f["recipient"], f["filename"]))
        except cu.DecryptionError as e:
            log("Buka file", f"file #{fid}: {e}", "Gagal")
            result = {"ok": False, "msg": str(e)}
        else:
            if not res.signature_valid:
                log("Buka file", f"file #{fid}: tanda tangan tidak valid", "Gagal verifikasi")
                result = {"ok": False, "msg": "Tanda tangan tidak valid: file tidak terbukti berasal dari pengirim atau sudah diubah."}
            else:
                get_db().execute("UPDATE files SET opened_at=COALESCE(opened_at, datetime('now','localtime')) WHERE id=?", (fid,))
                get_db().commit()
                log("Buka file", f"file #{fid}, tanda tangan valid", "Sukses")
                if action == "download":
                    return send_file(io.BytesIO(res.plaintext), as_attachment=True, download_name=f["filename"])
                preview = None
                if f["filename"].lower().endswith((".txt", ".csv", ".md", ".json")):
                    preview = res.plaintext[:600].decode("utf-8", errors="replace")
                result = {"ok": True, "sha": res.plaintext_sha256, "preview": preview}
    return render_template("detail.html", f=f, result=result)


@app.route("/keys")
@login_required("user")
def keys():
    return render_template("keys.html", fp=cu.fingerprint(g.user["public_key_pem"]),
                           pub=g.user["public_key_pem"].decode(), iterations=cu.PBKDF2_ITERATIONS)


@app.route("/keys/password", methods=["POST"])
@login_required("user")
def change_password():
    old = request.form.get("old_password", "")
    new = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")
    if len(new) < 8:
        flash("Password baru minimal 8 karakter.", "bad")
        return redirect(url_for("keys"))
    if new != confirm:
        flash("Konfirmasi password baru tidak sama.", "bad")
        return redirect(url_for("keys"))
    if not bcrypt.checkpw(old.encode(), g.user["password_hash"]):
        log("Ganti password", "password lama salah", "Gagal")
        flash("Password lama salah.", "bad")
        return redirect(url_for("keys"))
    # Buka kunci privat dengan password lama, lalu enkripsi ulang dengan password baru.
    # Pasangan kunci RSA tetap sama, sehingga file lama tetap bisa dibuka.
    priv = cu.unlock_private_key(g.user["enc_private_key"], g.user["kdf_salt"], g.user["key_nonce"], old)
    prot = cu.protect_private_key(priv, new)
    del priv
    get_db().execute(
        "UPDATE users SET password_hash=?, enc_private_key=?, kdf_salt=?, key_nonce=? WHERE id=?",
        (bcrypt.hashpw(new.encode(), bcrypt.gensalt(rounds=BCRYPT_ROUNDS)), prot["enc_private_key"],
         prot["kdf_salt"], prot["key_nonce"], g.user["id"]))
    get_db().commit()
    log("Ganti password", "kunci privat dienkripsi ulang", "Sukses")
    flash("Password diganti. Kunci privat dienkripsi ulang dengan password baru; file lama tetap bisa dibuka.", "ok")
    return redirect(url_for("keys"))


# --------------------------------------------------------------------------
# Admin
# --------------------------------------------------------------------------
@app.route("/admin")
@login_required("admin")
def admin_users():
    db = get_db()
    users = db.execute("SELECT * FROM users ORDER BY role, username").fetchall()
    stats = {
        "users": db.execute("SELECT COUNT(*) FROM users WHERE role='user'").fetchone()[0],
        "files": db.execute("SELECT COUNT(*) FROM files").fetchone()[0],
        "fails": db.execute("SELECT COUNT(*) FROM logs WHERE action='Login' AND result='Gagal' "
                            "AND created_at >= datetime('now','localtime','-1 day')").fetchone()[0],
    }
    fps = {u["id"]: cu.fingerprint(u["public_key_pem"]) for u in users if u["public_key_pem"]}
    return render_template("admin_users.html", users=users, stats=stats, fps=fps)


@app.route("/admin/users/<int:uid>/toggle", methods=["POST"])
@login_required("admin")
def admin_toggle(uid):
    u = get_db().execute("SELECT * FROM users WHERE id=? AND role='user'", (uid,)).fetchone()
    if u:
        get_db().execute("UPDATE users SET is_active=1-is_active WHERE id=?", (uid,))
        get_db().commit()
        log("Ubah status akun", f"{u['username']} → {'nonaktif' if u['is_active'] else 'aktif'}", "Sukses")
    return redirect(url_for("admin_users"))


@app.route("/admin/logs")
@login_required("admin")
def admin_logs():
    rows = get_db().execute("SELECT * FROM logs ORDER BY id DESC LIMIT 200").fetchall()
    return render_template("admin_logs.html", rows=rows)


@app.route("/admin/storage")
@login_required("admin")
def admin_storage():
    rows = get_db().execute(
        "SELECT f.id, f.size, f.nonce, f.wrapped_key, f.ciphertext, f.signature, s.username AS sender, r.username AS recipient "
        "FROM files f JOIN users s ON s.id=f.sender_id JOIN users r ON r.id=f.recipient_id ORDER BY f.id DESC").fetchall()
    return render_template("admin_storage.html", rows=rows)


@app.errorhandler(400)
def bad_request(_e):
    return render_template("error.html", code=400, msg="Permintaan ditolak: token keamanan form tidak valid atau kedaluwarsa. Muat ulang halaman lalu coba lagi."), 400


@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403, msg="Anda tidak memiliki akses ke halaman atau file ini."), 403


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404, msg="Halaman atau file tidak ditemukan."), 404


@app.errorhandler(413)
def too_large(_e):
    flash(f"Ukuran file melebihi batas {MAX_FILE_MB} MB.", "bad")
    return redirect(url_for("send"))


# --------------------------------------------------------------------------
# Perintah CLI
# --------------------------------------------------------------------------
@app.cli.command("init-db")
def init_db_cmd():
    """Buat tabel basis data."""
    init_db()
    click.echo("Basis data siap: instance/secureshare.db")


@app.cli.command("create-admin")
@click.option("--username", default="admin")
@click.password_option(prompt="Password admin")
def create_admin_cmd(username, password):
    """Buat akun admin (password diketik saat dijalankan, tidak disimpan di repo)."""
    init_db()
    if get_db().execute("SELECT 1 FROM users WHERE username=?", (username.lower(),)).fetchone():
        click.echo(f"Akun '{username}' sudah ada di basis data, tidak dibuat ulang.")
        return
    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=BCRYPT_ROUNDS))
    get_db().execute("INSERT INTO users (username, full_name, role, password_hash) VALUES (?,?,?,?)",
                     (username.lower(), "Administrator", "admin", pw_hash))
    get_db().commit()
    click.echo(f"Admin '{username}' dibuat.")


if __name__ == "__main__":
    app.run(debug=True)
