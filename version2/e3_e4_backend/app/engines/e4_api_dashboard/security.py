import hashlib
import hmac
import os
import secrets
import time

PERMISSIONS = {
    "System Admin":     {"view", "start_run", "update_alert"},
    "Security Analyst": {"view", "update_alert"},
    "NetOps Admin":     {"view"},
}


def hash_password(password):
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    try:
        _, salt, digest = stored.split("$")
        test = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1)
        return hmac.compare_digest(test, bytes.fromhex(digest))
    except (ValueError, TypeError):
        return False


def new_token():
    return secrets.token_urlsafe(32)


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


class LoginLimiter:
    MAX_FAILS = 5
    WINDOW = 300

    def __init__(self):
        self._fails = {}

    def blocked(self, username):
        times = [t for t in self._fails.get(username, []) if time.time() - t < self.WINDOW]
        self._fails[username] = times
        return len(times) >= self.MAX_FAILS

    def fail(self, username):
        self._fails.setdefault(username, []).append(time.time())

    def clear(self, username):
        self._fails.pop(username, None)
