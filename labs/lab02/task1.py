import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

PASSWORD_ITERATIONS = 600_000
SESSION_TIMEOUT_SEC = 900
EMAIL_PATTERN = r"[A-Za-z][A-Za-z0-9_]{2,63}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"


class User:
    def __init__(self, username, email, password, role="user", active=True):
        self.username = username
        self.email = email
        self.role = role
        self.active = active
        self.set_password(password)

    @property
    def email(self):
        return self._email

    @email.setter
    def email(self, value):
        if not isinstance(value, str) or not re.fullmatch(EMAIL_PATTERN, value):
            raise ValueError("Invalid email address")
        self._email = value

    def set_password(self, password: str):
        if not isinstance(password, str) or not password:
            raise ValueError("Password must be a non-empty string")
        self.__password_salt = os.urandom(16)
        self.__password_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), self.__password_salt, PASSWORD_ITERATIONS
        )

    def check_password(self, password: str) -> bool:
        if not isinstance(password, str):
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), self.__password_salt, PASSWORD_ITERATIONS
        )
        return hmac.compare_digest(self.__password_hash, candidate)

    def deactivate(self):
        self.active = False

    def __str__(self):
        return (
            f"User: {self.username}, Email: {self.email}, "
            f"Role: {self.role}, Active: {self.active}"
        )


class Admin(User):
    def __init__(self, username, email, password, permissions=None):
        super().__init__(username, email, password, role="admin")
        self.permissions = set(permissions or ())

    def grant_permission(self, permission: str):
        self.permissions.add(permission)

    def revoke_permission(self, permission: str):
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions

    def __str__(self):
        return f"{super().__str__()}, Permissions: {sorted(self.permissions)}"


class Session:
    def __init__(self, ip: str):
        self.ip = ip
        self.login_time = datetime.now(UTC)
        self.last_activity = self.login_time

    def touch(self):
        self.last_activity = datetime.now(UTC)

    def is_active(self, timeout_sec: int) -> bool:
        if timeout_sec <= 0:
            raise ValueError("Timeout must be positive")
        elapsed = datetime.now(UTC) - self.last_activity
        return elapsed < timedelta(seconds=timeout_sec)


@dataclass
class AuditEntry:
    timestamp: datetime
    username: str
    action: str


class AuditLog:
    def __init__(self):
        self.records = []

    def add_log(self, username, action):
        self.records.append(AuditEntry(datetime.now(UTC), username, action))

    def show_all(self):
        for record in self.records:
            print(
                f"{record.timestamp.isoformat()} | {record.username} | {record.action}"
            )


class UserAccount:
    def __init__(self, user: User, session=None, audit_log=None):
        self.user = user
        self.session = session
        self.audit_log = audit_log if audit_log is not None else AuditLog()

    def login(self, username, password, ip):
        if (
            self.user.active
            and username == self.user.username
            and self.user.check_password(password)
        ):
            self.session = Session(ip)
            self.session.touch()
            self.audit_log.add_log(username, "login_success")
            return True
        self.audit_log.add_log(username, "login_failure")
        return False

    def is_authenticated(self) -> bool:
        if not self.user.active or self.session is None:
            return False
        return self.session.is_active(SESSION_TIMEOUT_SEC)

    def logout(self):
        self.session = None
        self.audit_log.add_log(self.user.username, "logout")

    def __getitem__(self, key):
        if key not in ("user", "session", "audit_log"):
            raise KeyError(key)
        return getattr(self, key)

    def __setitem__(self, key, value):
        allowed = {
            "user": User,
            "session": (Session, type(None)),
            "audit_log": AuditLog,
        }
        if key not in allowed:
            raise KeyError(key)
        if not isinstance(value, allowed[key]):
            raise TypeError(f"Invalid type for {key}")
        if key == "user" and value is not self.user:
            self.session = None
        setattr(self, key, value)
