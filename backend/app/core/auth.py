"""Secure password hashing (scrypt) and opaque SHA-256-hashed session token utilities."""

import base64
import hashlib
import hmac
import re
import secrets

_SCRYPT_N = 16_384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SALT_BYTES = 16

SESSION_COOKIE_NAME = "psa_session"
_USERNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{2,31})$")


def normalize_username(raw: str) -> str:
    """Normalize and validate an account username."""
    cleaned = (raw or "").strip().lower()
    if not _USERNAME_RE.match(cleaned):
        raise ValueError(
            "Username must be 3-32 lowercase alphanumeric characters (dots, underscores, or hyphens allowed inside)."
        )
    return cleaned


def hash_password(password: str) -> str:
    """Hash a password using memory-hard ``hashlib.scrypt`` with a unique CSPRNG salt."""
    salt = secrets.token_bytes(_SALT_BYTES)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    hash_b64 = base64.b64encode(derived).decode("ascii")
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt_b64}${hash_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored ``scrypt`` hash using constant-time comparison."""
    try:
        scheme, n_s, r_s, p_s, salt_b64, expected_b64 = stored_hash.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(expected_b64.encode("ascii"))
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(derived, expected)


# Precomputed dummy hash so logins for unknown usernames perform equivalent scrypt work.
_DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(24))


def verify_dummy_password(password: str) -> None:
    """Run constant-cost dummy verification to reduce username-enumeration timing leaks."""
    verify_password(password, _DUMMY_PASSWORD_HASH)


def generate_session_token() -> tuple[str, str]:
    """Return ``(raw_token_for_client, sha256_hash_for_db)``."""
    raw = secrets.token_urlsafe(32)
    return raw, hash_session_token(raw)


def hash_session_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of a session token (only hashes are stored in SQLite)."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def hash_content_digest(content: str) -> str:
    """Return SHA-256 hex digest so history never stores raw submitted URLs or messages."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()
