
# Demo-only OTP strategy (fixed OTP '123456' for educational purposes)
from .strategy import AuthStrategy

class OtpAuth(AuthStrategy):
    def login(self, db, username, otp):
        if otp == "123456":
            row = db.query("SELECT id, username FROM users WHERE username=?", (username,))
            return dict(row[0]) if row else None
        return None
