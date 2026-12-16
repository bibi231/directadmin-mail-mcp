from __future__ import annotations

import socket
import sys
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

import keyring
import pytest
from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from fake_imap import FakeImapServer  # noqa: E402

PASSWORD = "S3cret-Test-Pw!"
ADDRESS = "info@example.com"


class MemoryKeyring(KeyringBackend):
    priority = 1  # type: ignore[assignment]

    def __init__(self):
        super().__init__()
        self.store: dict[tuple[str, str], str] = {}

    def get_password(self, service, username):
        return self.store.get((service, username))

    def set_password(self, service, username, password):
        self.store[(service, username)] = password

    def delete_password(self, service, username):
        if (service, username) not in self.store:
            raise PasswordDeleteError("missing")
        del self.store[(service, username)]


@pytest.fixture(autouse=True)
def memory_keyring(monkeypatch, tmp_path):
    kr = MemoryKeyring()
    keyring.set_keyring(kr)
    monkeypatch.setenv("DA_MAIL_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("DA_MAIL_CONFIG", str(tmp_path / "da-mail.toml"))
    yield kr


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_msg(
    subject="Hello",
    frm="Ada Customer <ada@client.test>",
    to=ADDRESS,
    body="Plain body text",
    html=None,
    message_id=None,
    in_reply_to=None,
    references=None,
    date="Mon, 02 Nov 2026 10:00:00 +0100",
    attachments=(),
    reply_to=None,
    cc=None,
) -> bytes:
    m = EmailMessage()
    m["From"] = frm
    m["To"] = to
    if cc:
        m["Cc"] = cc
    if reply_to:
        m["Reply-To"] = reply_to
    m["Subject"] = subject
    m["Date"] = date
    m["Message-ID"] = message_id or f"<{abs(hash((subject, body, frm)))}@client.test>"
    if in_reply_to:
        m["In-Reply-To"] = in_reply_to
    if references:
        m["References"] = references
    m.set_content(body)
    if html:
        m.add_alternative(html, subtype="html")
    for name, ctype, data in attachments:
        maintype, subtype = ctype.split("/")
        m.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    return m.as_bytes()


class SmtpSink:
    def __init__(self):
        self.messages: list[dict] = []

    async def handle_DATA(self, server, session, envelope):
        self.messages.append({"from": envelope.mail_from, "rcpts": list(envelope.rcpt_tos), "data": envelope.content})
        return "250 OK"


def write_config(path: Path, imap_port: int, smtp_port: int, state: Path, extra_settings: str = "", extra: str = "") -> Path:
    path.write_text(
        f"""
[settings]
state_dir = '{state.as_posix()}'
send_per_minute = 5
{extra_settings}

[[accounts]]
name = "info"
address = "{ADDRESS}"
display_name = "Example Info"
imap_host = "127.0.0.1"
imap_port = {imap_port}
imap_security = "plain"
smtp_host = "127.0.0.1"
smtp_port = {smtp_port}
smtp_security = "plain"
username = "{ADDRESS}"
{extra}
""",
        encoding="utf-8",
    )
    return path


@pytest.fixture
def mail_env(tmp_path, memory_keyring):
    from aiosmtpd.controller import Controller
    from aiosmtpd.smtp import AuthResult

    imap = FakeImapServer({ADDRESS: PASSWORD}).start()
    sink = SmtpSink()

    def auth(server, session, envelope, mechanism, auth_data):
        ok = auth_data.login.decode() == ADDRESS and auth_data.password.decode() == PASSWORD
        return AuthResult(success=ok)

    port = free_port()
    ctrl = Controller(sink, hostname="127.0.0.1", port=port, authenticator=auth, auth_require_tls=False)
    ctrl.start()
    memory_keyring.set_password("da-mail-mcp", ADDRESS, PASSWORD)
    cfg_path = write_config(tmp_path / "da-mail.toml", imap.port, port, tmp_path / "state")

    class Env:
        pass

    env = Env()
    env.imap, env.smtp, env.smtp_port, env.config_path, env.tmp = imap, sink, port, cfg_path, tmp_path
    env.store = imap.store
    yield env
    ctrl.stop()
    imap.stop()


def utc(y, m, d):
    return datetime(y, m, d, 12, 0, tzinfo=timezone.utc)
