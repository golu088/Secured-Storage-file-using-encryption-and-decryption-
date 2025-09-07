
# Secure File Storage (with Design Patterns)

This project demonstrates a secure file storage web app AND classic design patterns:
- **Singleton** for the database connection (`database.py`)
- **Factory Method** for selecting encryption algorithms (`encryption/factory.py`)
- **Strategy** for pluggable authentication methods (`auth/*`)

## Run
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

## Use
- Register → Login
- Upload file (encrypted with AES-GCM; symmetric key wrapped with RSA)
- Download (decrypts on server side)
- View your activity History
- Delete files

## Switch algorithm
Set env var: `ENCRYPTION_ALGO=AES` (default) or `RSA` (placeholder).

## Educational Notes
- Files use **AES-GCM (256-bit)** for encryption.
- AES key is wrapped using **RSA-OAEP (2048)** per user.
- DB is a **Singleton** to ensure one connection instance.
- Login uses **Strategy** (default: `PasswordAuth`). An `OtpAuth` demo is included.
