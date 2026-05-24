"""
Flask Folder Locker
PBKDF2-HMAC-SHA256 + AES-256-GCM
"""

import os
import io
import struct
import zipfile
from flask import Flask, render_template, request, send_file, flash, redirect, url_for
from werkzeug.utils import secure_filename
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

app = Flask(__name__)
app.secret_key = os.urandom(24)

SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
ITERATIONS = 600_000

MAGIC = b"FLDENC"
VERSION = 1
MAX_SIZE = 64 * 1024 * 1024  # 64 MB


def derive_key(password: str, salt: bytes, iterations: int = ITERATIONS) -> bytes:
    """Mengubah password menjadi AES key menggunakan PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def make_zip_from_uploaded_files(files) -> bytes:
    """Membuat ZIP dari banyak file upload tanpa menyimpan permanen di server."""
    zip_buffer = io.BytesIO()

    with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zip_file:
        total_size = 0

        for file in files:
            if not file or file.filename == "":
                continue

            filename = secure_filename(file.filename)
            data = file.read()
            total_size += len(data)

            if total_size > MAX_SIZE:
                raise ValueError("Total ukuran file maksimal 64 MB.")

            zip_file.writestr(filename, data)

    zip_data = zip_buffer.getvalue()

    if len(zip_data) == 0:
        raise ValueError("Tidak ada file yang dipilih.")

    return zip_data


def encrypt_zip_bytes(zip_data: bytes, password: str) -> bytes:
    """Enkripsi ZIP bytes menjadi format .folderenc."""
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, zip_data, None)

    header = (
        MAGIC +
        struct.pack("B", VERSION) +
        struct.pack(">I", ITERATIONS) +
        salt +
        nonce
    )

    return header + ciphertext


def decrypt_folderenc(data: bytes, password: str) -> bytes:
    """Dekripsi file .folderenc dan mengembalikan ZIP bytes."""
    offset = 0

    magic = data[offset:offset + 6]
    offset += 6
    if magic != MAGIC:
        raise ValueError("File bukan format .folderenc yang valid.")

    version = struct.unpack("B", data[offset:offset + 1])[0]
    offset += 1
    if version != VERSION:
        raise ValueError("Versi file tidak didukung.")

    iterations = struct.unpack(">I", data[offset:offset + 4])[0]
    offset += 4

    salt = data[offset:offset + SALT_SIZE]
    offset += SALT_SIZE

    nonce = data[offset:offset + NONCE_SIZE]
    offset += NONCE_SIZE

    ciphertext = data[offset:]

    key = derive_key(password, salt, iterations)

    try:
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ciphertext, None)
    except Exception:
        raise ValueError("Password salah atau file telah dimodifikasi.")


def inspect_folderenc(data: bytes) -> dict:
    """Membaca header .folderenc tanpa decrypt isi folder."""
    offset = 0

    magic = data[offset:offset + 6]
    offset += 6
    if magic != MAGIC:
        raise ValueError("File bukan format .folderenc yang valid.")

    version = struct.unpack("B", data[offset:offset + 1])[0]
    offset += 1

    iterations = struct.unpack(">I", data[offset:offset + 4])[0]
    offset += 4

    salt = data[offset:offset + SALT_SIZE]
    offset += SALT_SIZE

    nonce = data[offset:offset + NONCE_SIZE]
    offset += NONCE_SIZE

    ciphertext = data[offset:]

    return {
        "magic": magic.decode(),
        "version": version,
        "iterations": iterations,
        "salt": salt.hex(),
        "nonce": nonce.hex(),
        "ciphertext_preview": ciphertext[:24].hex() + "...",
        "ciphertext_size": len(ciphertext)
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/encrypt", methods=["POST"])
def encrypt():
    files = request.files.getlist("files")
    password = request.form.get("password", "").strip()
    confirm = request.form.get("confirm", "").strip()

    if not files:
        flash("Pilih file terlebih dahulu.", "error")
        return redirect(url_for("index"))

    if not password:
        flash("Password tidak boleh kosong.", "error")
        return redirect(url_for("index"))

    if password != confirm:
        flash("Password dan konfirmasi tidak cocok.", "error")
        return redirect(url_for("index"))

    try:
        zip_data = make_zip_from_uploaded_files(files)
        encrypted = encrypt_zip_bytes(zip_data, password)
    except Exception as e:
        flash(str(e), "error")
        return redirect(url_for("index"))

    return send_file(
        io.BytesIO(encrypted),
        as_attachment=True,
        download_name="locked_folder.folderenc",
        mimetype="application/octet-stream"
    )


@app.route("/decrypt", methods=["POST"])
def decrypt():
    file = request.files.get("file")
    password = request.form.get("password", "").strip()

    if not file or file.filename == "":
        flash("Pilih file .folderenc terlebih dahulu.", "error")
        return redirect(url_for("index"))

    if not file.filename.endswith(".folderenc"):
        flash("File harus berekstensi .folderenc.", "error")
        return redirect(url_for("index"))

    if not password:
        flash("Password tidak boleh kosong.", "error")
        return redirect(url_for("index"))

    try:
        data = file.read()
        zip_data = decrypt_folderenc(data, password)
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("index"))

    return send_file(
        io.BytesIO(zip_data),
        as_attachment=True,
        download_name="unlocked_folder.zip",
        mimetype="application/zip"
    )


@app.route("/inspect", methods=["POST"])
def inspect():
    file = request.files.get("file")

    if not file or file.filename == "":
        flash("Pilih file .folderenc terlebih dahulu.", "error")
        return redirect(url_for("index"))

    try:
        info = inspect_folderenc(file.read())
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("index"))

    return render_template("index.html", info=info)


if __name__ == "__main__":
    app.run(debug=True, port=5000)
