"""
run_https.py — menjalankan SecureShare dengan HTTPS (TLS) untuk demo.

Jalankan:  python run_https.py            -> https://127.0.0.1:5000
           python run_https.py --lan      -> bisa diakses perangkat lain di jaringan yang sama

Kenapa tidak cukup `flask run --cert=adhoc`?
Server bawaan Flask melakukan TLS handshake di thread utama saat menerima koneksi.
Bila browser membuka koneksi cadangan yang tidak langsung mengirim data (Chrome sering
melakukannya), thread utama tertahan dan seluruh server macet (ERR_TIMED_OUT).
Skrip ini menunda handshake ke thread yang melayani tiap koneksi, sehingga satu koneksi
yang diam tidak menghentikan koneksi lain.

Sertifikat self-signed dibuat sekali dan disimpan di folder instance/ (tidak ikut ke Git).
"""
import argparse
import datetime
import ipaddress
import os
import socket
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from dotenv import load_dotenv
from werkzeug.serving import run_simple

BASE = Path(__file__).resolve().parent
load_dotenv(BASE / ".env")
os.environ.setdefault("SECURESHARE_HTTPS", "1")

from app import app  # noqa: E402  (diimpor setelah .env dimuat)

CERT = BASE / "instance" / "dev-cert.pem"
KEY = BASE / "instance" / "dev-key.pem"


def lan_ip() -> str:
    """Alamat IP laptop di jaringan lokal (tanpa benar-benar mengirim data)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def make_cert(ips: list[str]) -> None:
    """Buat sertifikat self-signed RSA-2048 berlaku 1 tahun untuk localhost dan IP laptop."""
    CERT.parent.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SecureShare Demo")])
    san = [x509.DNSName("localhost")] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .sign(key, hashes.SHA256()))
    KEY.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.TraditionalOpenSSL,
                                      serialization.NoEncryption()))
    CERT.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class LazyHandshakeContext(ssl.SSLContext):
    """SSLContext yang menunda handshake ke thread pelayan koneksi."""

    def wrap_socket(self, sock, server_side=False, do_handshake_on_connect=True, *args, **kwargs):
        return super().wrap_socket(sock, server_side=server_side, do_handshake_on_connect=False,
                                   *args, **kwargs)


def main():
    parser = argparse.ArgumentParser(description="Jalankan SecureShare dengan HTTPS")
    parser.add_argument("--lan", action="store_true", help="izinkan akses dari perangkat lain di jaringan yang sama")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()

    ip = lan_ip()
    if not CERT.exists() or not KEY.exists():
        make_cert(["127.0.0.1"] + ([ip] if ip != "127.0.0.1" else []))
        print(f"Sertifikat self-signed dibuat: {CERT}")

    ctx = LazyHandshakeContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CERT, KEY)

    host = "0.0.0.0" if args.lan else "127.0.0.1"
    print(f"\nSecureShare berjalan dengan HTTPS:  https://127.0.0.1:{args.port}")
    if args.lan:
        print(f"Dari perangkat lain di jaringan yang sama:  https://{ip}:{args.port}")
    print("Browser akan memperingatkan sertifikat self-signed; pilih Advanced → Continue.\n")
    run_simple(host, args.port, app, ssl_context=ctx, threaded=True)


if __name__ == "__main__":
    main()
