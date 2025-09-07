
import os, secrets
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, send_file, session
from werkzeug.security import generate_password_hash
from werkzeug.utils import secure_filename

from secure_file_storage.database import Database
from secure_file_storage.encryption.factory import EncryptionFactory
from secure_file_storage.encryption.rsa import RSAEncryption
from secure_file_storage.auth.password_auth import PasswordAuth
from cryptography.hazmat.primitives import serialization

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "storage.db")
STORAGE_DIR = os.path.join(BASE_DIR, "secure_file_storage", "storage")
KEYS_DIR = os.path.join(BASE_DIR, "secure_file_storage", "keys")
TMP_DIR = os.path.join(BASE_DIR, "secure_file_storage", "tmp")
os.makedirs(STORAGE_DIR, exist_ok=True)
os.makedirs(KEYS_DIR, exist_ok=True)
os.makedirs(TMP_DIR, exist_ok=True)

app = Flask(__name__, template_folder="secure_file_storage/templates", static_folder="secure_file_storage/static")
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret")
app.config["ENCRYPTION_ALGO"] = os.environ.get("ENCRYPTION_ALGO", "AES")  # switchable via Factory

def db():
    return Database.get_instance(DB_PATH)

def log_action(user_id, action, filename=None):
    db().execute("INSERT INTO audit_log (user_id, action, filename, timestamp) VALUES (?,?,?,?)",
                 (user_id, action, filename, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))

def current_user():
    uid = session.get("uid")
    uname = session.get("uname")
    return {"id": uid, "username": uname} if uid else None

@app.route("/")
def index():
    if current_user():
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"].strip()
        try:
            db().execute("INSERT INTO users (username, password_hash) VALUES (?,?)",
                         (username, generate_password_hash(password)))
            flash("Registered successfully. Please login.")
            return redirect(url_for("login"))
        except Exception as e:
            flash("Registration failed: " + str(e))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"].strip()

        # Strategy pattern in action
        auth = PasswordAuth()
        user = auth.login(db(), username, password)
        if user:
            session["uid"] = user["id"]
            session["uname"] = user["username"]
            log_action(user["id"], "login")
            return redirect(url_for("dashboard"))
        flash("Invalid credentials.")
    return render_template("login.html")

@app.route("/logout")
def logout():
    if current_user():
        log_action(current_user()["id"], "logout")
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
def dashboard():
    if not current_user():
        return redirect(url_for("login"))
    files = db().query("SELECT id, original_filename, uploaded_at FROM files WHERE owner_id=? ORDER BY id DESC",
                       (current_user()["id"],))
    return render_template("dashboard.html", files=files, user=current_user())

@app.route("/upload", methods=["POST"])
def upload():
    if not current_user():
        return redirect(url_for("login"))
    f = request.files.get("file")
    if not f or f.filename == "":
        flash("No file selected")
        return redirect(url_for("dashboard"))

    filename = secure_filename(f.filename)
    data = f.read()

    # Factory pattern in action (AES by default)
    enc_impl = EncryptionFactory.create(app.config["ENCRYPTION_ALGO"])
    enc_bundle, sym_key = enc_impl.encrypt(data)

    # Wrap symmetric key using per-user RSA
    rsa = RSAEncryption()
    user_key_dir = os.path.join(KEYS_DIR, str(current_user()["id"]))
    os.makedirs(user_key_dir, exist_ok=True)
    priv_path = os.path.join(user_key_dir, "private.pem")
    pub_path = os.path.join(user_key_dir, "public.pem")

    if not (os.path.exists(priv_path) and os.path.exists(pub_path)):
        private_key, public_key = rsa.generate_keys()
        rsa.save_keys(private_key, public_key, priv_path, pub_path)

    with open(pub_path, "rb") as fpub:
        public_key = serialization.load_pem_public_key(fpub.read())
    wrapped_key = rsa.wrap_key(sym_key, public_key)

    # Store encrypted file + wrapped key
    user_dir = os.path.join(STORAGE_DIR, str(current_user()["id"]))
    os.makedirs(user_dir, exist_ok=True)
    enc_name = secrets.token_hex(8) + ".enc"
    key_name = enc_name.replace(".enc", ".key")
    enc_path = os.path.join(user_dir, enc_name)
    key_path = os.path.join(user_dir, key_name)
    with open(enc_path, "wb") as ef:
        ef.write(enc_bundle)
    with open(key_path, "wb") as kf:
        kf.write(wrapped_key)

    db().execute("""INSERT INTO files (owner_id, original_filename, enc_path, key_path, uploaded_at)
                 VALUES (?,?,?,?,?)""", (current_user()["id"], filename, enc_path, key_path,
                                           datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    log_action(current_user()["id"], "upload", filename)
    flash("File encrypted and uploaded.")
    return redirect(url_for("dashboard"))

@app.route("/download/<int:file_id>")
def download(file_id):
    if not current_user():
        return redirect(url_for("login"))
    rows = db().query("SELECT owner_id, original_filename, enc_path, key_path FROM files WHERE id=?", (file_id,))
    if not rows or rows[0]["owner_id"] != current_user()["id"]:
        flash("Not authorized")
        return redirect(url_for("dashboard"))
    row = rows[0]

    # Load keys
    rsa = RSAEncryption()
    user_key_dir = os.path.join(KEYS_DIR, str(current_user()["id"]))
    priv_path = os.path.join(user_key_dir, "private.pem")
    with open(priv_path, "rb") as fpriv:
        private_key = serialization.load_pem_private_key(fpriv.read(), password=None)

    with open(row["key_path"], "rb") as kf:
        wrapped_key = kf.read()
    sym_key = rsa.unwrap_key(wrapped_key, private_key)

    with open(row["enc_path"], "rb") as ef:
        enc_bundle = ef.read()

    enc_impl = EncryptionFactory.create(app.config["ENCRYPTION_ALGO"])
    try:
        plain = enc_impl.decrypt(enc_bundle, sym_key)
    except Exception:
        flash("Decryption failed.")
        return redirect(url_for("dashboard"))

    # Save temporarily to serve
    user_tmp = os.path.join(TMP_DIR, str(current_user()["id"]))
    os.makedirs(user_tmp, exist_ok=True)
    out_path = os.path.join(user_tmp, row["original_filename"])
    with open(out_path, "wb") as of:
        of.write(plain)

    log_action(current_user()["id"], "download", row["original_filename"])
    return send_file(out_path, as_attachment=True, download_name=row["original_filename"])

@app.route("/delete/<int:file_id>", methods=["POST"])
def delete(file_id):
    if not current_user():
        return redirect(url_for("login"))
    rows = db().query("SELECT owner_id, original_filename, enc_path, key_path FROM files WHERE id=?", (file_id,))
    if not rows or rows[0]["owner_id"] != current_user()["id"]:
        flash("Not authorized")
        return redirect(url_for("dashboard"))
    row = rows[0]
    try:
        if os.path.exists(row["enc_path"]): os.remove(row["enc_path"])
        if os.path.exists(row["key_path"]): os.remove(row["key_path"])
    except Exception:
        pass
    db().execute("DELETE FROM files WHERE id=?", (file_id,))
    log_action(current_user()["id"], "delete", row["original_filename"])
    flash("Deleted.")
    return redirect(url_for("dashboard"))

@app.route("/history")
def history():
    if not current_user():
        return redirect(url_for("login"))
    logs = db().query("SELECT action, filename, timestamp FROM audit_log WHERE user_id=? ORDER BY id DESC",
                      (current_user()["id"],))
    return render_template("history.html", logs=logs, user=current_user())

if __name__ == "__main__":
    app.run(debug=True)
