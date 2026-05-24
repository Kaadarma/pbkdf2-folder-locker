# PBKDF2 Folder Locker — Flask

Aplikasi lokal berbasis Flask untuk mengunci isi folder / banyak file menggunakan PBKDF2-HMAC-SHA256 dan AES-256-GCM.

## Struktur Project

```text
flask_folder_locker/
├── app.py
├── requirements.txt
└── templates/
    └── index.html
```

## Cara Menjalankan

```bash
pip install -r requirements.txt
python app.py
```

Buka browser:

```text
http://localhost:5000
```

## Cara Pakai

### Enkripsi
1. Pilih banyak file / isi folder.
2. Masukkan password dan konfirmasi.
3. Klik enkripsi.
4. File `locked_folder.folderenc` akan terdownload.

### Dekripsi
1. Upload file `.folderenc`.
2. Masukkan password yang sama.
3. Klik dekripsi.
4. File `unlocked_folder.zip` akan terdownload.

### Cek Header
Upload file `.folderenc` untuk melihat MAGIC, VERSION, ITERATIONS, SALT, NONCE, dan preview CIPHERTEXT.

## Alur Teknis

```text
Folder/File
    ↓
ZIP di memori
    ↓
Password + Salt
    ↓
PBKDF2-HMAC-SHA256 (600.000 iterasi)
    ↓
AES Key 32 byte
    ↓
AES-256-GCM Encrypt
    ↓
File .folderenc
```
