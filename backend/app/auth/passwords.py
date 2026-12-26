"""Password hashes (Argon2id) and the password policy."""

from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.core.errors import ApiError

#: Argon2id with the library's defaults (RFC 9106 low-memory profile). Tests replace it with a cheaper one.
HASHER = PasswordHasher()
MIN_LENGTH = 12
MAX_LENGTH = 256
#: Compared with when the user does not exist, so an unknown name takes as long as a wrong password.
_DUMMY: list[str] = []


def hash_password(password: str) -> str:
    return HASHER.hash(password)


def verify(password_hash: str, password: str) -> bool:
    try:
        return HASHER.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    try:
        return HASHER.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def burn(password: str) -> None:
    """Spend the time of one verification (login of an unknown user)."""
    if not _DUMMY:
        _DUMMY.append(HASHER.hash("leuchtfeuer-dummy-password"))
    verify(_DUMMY[0], password)


def check_policy(password: str, *, username: str, current: str | None = None) -> None:
    """A new password: 12 to 256 characters, not the user name, not the current password (422 ``weak_password``)."""
    if len(password) < MIN_LENGTH:
        raise ApiError(422, "weak_password", f"The password needs at least {MIN_LENGTH} characters.")
    if len(password) > MAX_LENGTH:
        raise ApiError(422, "weak_password", f"The password may have at most {MAX_LENGTH} characters.")
    if password.strip().lower() == username.strip().lower():
        raise ApiError(422, "weak_password", "The password must differ from the user name.")
    if current is not None and password == current:
        raise ApiError(422, "weak_password", "The new password must differ from the current one.")
