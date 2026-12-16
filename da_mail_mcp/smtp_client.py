"""SMTP submission (465 implicit TLS or 587 STARTTLS)."""

from __future__ import annotations

import smtplib
import ssl
from contextlib import contextmanager
from email.message import EmailMessage

from .config import Account
from .credentials import get_account_password

SMTP_TIMEOUT = 30           # connecting
SMTP_TRANSFER_TIMEOUT = 180 # sending large messages on slow uplinks


class SmtpError(Exception):
    pass


def _ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


@contextmanager
def smtp_session(acc: Account, password: str | None = None, login: bool = True):
    password = password if password is not None else get_account_password(acc)
    try:
        if acc.smtp_security == "ssl":
            conn: smtplib.SMTP = smtplib.SMTP_SSL(acc.smtp_host, acc.smtp_port, timeout=SMTP_TIMEOUT, context=_ctx())
        else:
            conn = smtplib.SMTP(acc.smtp_host, acc.smtp_port, timeout=SMTP_TIMEOUT)
        try:
            conn.sock.settimeout(SMTP_TRANSFER_TIMEOUT)
        except Exception:
            pass
        conn.ehlo()
        if acc.smtp_security == "starttls":
            if not conn.has_extn("starttls"):
                conn.quit()
                raise SmtpError(f"{acc.smtp_host} does not offer STARTTLS; refusing to send credentials in clear")
            conn.starttls(context=_ctx())
            conn.ehlo()
    except (OSError, smtplib.SMTPException) as exc:
        raise SmtpError(f"cannot connect to SMTP {acc.smtp_host}:{acc.smtp_port}: {exc}") from exc
    try:
        if login:
            try:
                conn.login(acc.username, password)
            except smtplib.SMTPAuthenticationError as exc:
                raise SmtpError(f"SMTP login failed for {acc.username}: {exc.smtp_code}") from None
            except smtplib.SMTPNotSupportedError:
                raise SmtpError(f"{acc.smtp_host} does not offer AUTH on this connection") from None
        yield conn
    finally:
        try:
            conn.quit()
        except Exception:
            pass


def send(acc: Account, msg: EmailMessage, recipients: list[str]) -> dict:
    with smtp_session(acc) as conn:
        try:
            refused = conn.send_message(msg, from_addr=acc.address, to_addrs=recipients)
        except smtplib.SMTPRecipientsRefused as exc:
            raise SmtpError(f"all recipients refused: {', '.join(exc.recipients)}") from None
        except smtplib.SMTPException as exc:
            raise SmtpError(f"send failed: {exc}") from None
    return {"refused": sorted(refused.keys()) if refused else []}


def check(acc: Account, password: str | None = None) -> dict:
    """EHLO + AUTH only. Never sends mail."""
    with smtp_session(acc, password=password) as conn:
        features = sorted(conn.esmtp_features.keys())
    return {"ok": True, "features": features}
