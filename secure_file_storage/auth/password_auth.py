
from .strategy import AuthStrategy
from werkzeug.security import check_password_hash

class PasswordAuth(AuthStrategy):
    def login(self, db, username, password):
        rows = db.query("SELECT id, username, password_hash FROM users WHERE username=?", (username,))
        if not rows:
            return None
        row = rows[0]
        if check_password_hash(row["password_hash"], password):
            return {"id": row["id"], "username": row["username"]}
        return None
