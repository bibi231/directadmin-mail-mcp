"""Secret lookup and storage.

Passwords and DirectAdmin Login Keys live in the OS keyring (Windows Credential
Manager on Windows) or in environment variables. Nothing in this module logs or
returns a secret to a caller other than the code that opens the connection.
"""

from __future__ import annotations

import os
import secrets as _secrets
import string

import keyring
from keyring.errors import PasswordDeleteError

from .config import KEYRING_DA_SERVICE, KEYRING_SERVICE, Account, DAServer


class SecretError(Exception):
    """A required secret could not be found. The message never contains the secret."""


def get_account_password(acc: Account) -> str:
    if acc.password_source == "env":
        value = os.environ.get(acc.password_env or "")
        if not value:
            raise SecretError(f"environment variable {acc.password_env} is not set for {acc.address}")
        return value
    value = keyring.get_password(KEYRING_SERVICE, acc.secret_user)
    if not value:
        raise SecretError(
            f"no keyring password for {acc.address}; run: damail.py add-account --address {acc.address}"
        )
    return value


def has_account_password(acc: Account) -> bool:
    try:
        get_account_password(acc)
        return True
    except SecretError:
        return False


def set_mailbox_password(address: str, password: str) -> None:
    keyring.set_password(KEYRING_SERVICE, address.lower(), password)


def get_mailbox_password(address: str) -> str | None:
    return keyring.get_password(KEYRING_SERVICE, address.lower())


def delete_mailbox_password(address: str) -> None:
    try:
        keyring.delete_password(KEYRING_SERVICE, address.lower())
    except PasswordDeleteError:
        pass


def get_da_login_key(srv: DAServer) -> str:
    if srv.login_key_source == "env":
        value = os.environ.get(srv.login_key_env or "")
        if not value:
            raise SecretError(f"environment variable {srv.login_key_env} is not set for DA server {srv.name}")
        return value
    value = keyring.get_password(KEYRING_DA_SERVICE, srv.name)
    if not value:
        raise SecretError(f"no keyring Login Key for DA server {srv.name}; run: damail.py set-da-key --server {srv.name}")
    return value


def set_da_login_key(server_name: str, key: str) -> None:
    keyring.set_password(KEYRING_DA_SERVICE, server_name, key)


_SYMBOLS = "!#%+-=_.~^"  # safe in URL-encoded form posts and shells


def generate_password(length: int = 24) -> str:
    """Strong random password with at least one lower, upper, digit and symbol."""
    if length < 12:
        raise ValueError("password length must be >= 12")
    alphabet = string.ascii_letters + string.digits + _SYMBOLS
    while True:
        pw = "".join(_secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in pw)
            and any(c.isupper() for c in pw)
            and any(c.isdigit() for c in pw)
            and any(c in _SYMBOLS for c in pw)
        ):
            return pw
