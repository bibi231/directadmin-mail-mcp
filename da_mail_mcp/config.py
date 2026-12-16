"""Configuration loading.

The config file (default ``~/.secrets/da-mail.toml``, override with the
``DA_MAIL_CONFIG`` environment variable) lists mailboxes and DirectAdmin
servers. It never holds passwords: those come from the OS keyring (Windows
Credential Manager) or from an environment variable named in the config.
"""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

KEYRING_SERVICE = "da-mail-mcp"
KEYRING_DA_SERVICE = "da-mail-mcp:directadmin"

_SECRET_KEYS = {"password", "pass", "passwd", "login_key", "key", "secret", "token"}
_SECURITY_CHOICES = {"ssl", "starttls", "plain"}
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class ConfigError(Exception):
    """Raised when the config file is missing or invalid."""


def default_config_path() -> Path:
    env = os.environ.get("DA_MAIL_CONFIG")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".secrets" / "da-mail.toml"


def default_state_dir() -> Path:
    env = os.environ.get("DA_MAIL_HOME")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".da-mail-mcp"


@dataclass
class Settings:
    state_dir: Path
    sandbox_dir: Path
    audit_log: Path
    attachment_roots: list[Path]
    send_per_minute: int = 5
    send_per_hour: int = 30
    send_per_day: int = 100
    max_recipients: int = 25
    allow_direct_send: bool = False
    max_attachment_mb: int = 25
    default_account: str | None = None


@dataclass
class Account:
    name: str
    address: str
    imap_host: str
    smtp_host: str
    username: str
    display_name: str = ""
    imap_port: int = 993
    imap_security: str = "ssl"
    smtp_port: int = 465
    smtp_security: str = "ssl"
    password_source: str = "keyring"  # keyring | env
    password_env: str | None = None
    keyring_user: str | None = None  # defaults to the address
    drafts_folder: str | None = None
    sent_folder: str | None = None
    trash_folder: str | None = None
    junk_folder: str | None = None
    archive_folder: str | None = None
    save_sent: bool = True
    da_server: str | None = None
    signature_text: str = ""  # appended to every new draft and reply (plain-text part)
    signature_html: str = ""  # appended to the HTML part; loaded from signature_html_file

    @property
    def domain(self) -> str:
        return self.address.split("@", 1)[1].lower()

    @property
    def secret_user(self) -> str:
        return self.keyring_user or self.address.lower()

    def from_header(self) -> str:
        from email.utils import formataddr

        return formataddr((self.display_name, self.address)) if self.display_name else self.address

    def public_dict(self) -> dict:
        """Description safe to return to the model (no secrets)."""
        return {
            "name": self.name,
            "address": self.address,
            "display_name": self.display_name,
            "imap": f"{self.imap_host}:{self.imap_port} ({self.imap_security})",
            "smtp": f"{self.smtp_host}:{self.smtp_port} ({self.smtp_security})",
            "password_source": self.password_source,
            "da_server": self.da_server,
        }


@dataclass
class DAServer:
    name: str
    url: str
    username: str
    domains: list[str] = field(default_factory=list)
    login_key_source: str = "keyring"  # keyring | env
    login_key_env: str | None = None
    verify_tls: bool = True
    timeout: float = 20.0

    def public_dict(self) -> dict:
        return {
            "name": self.name,
            "url": self.url,
            "username": self.username,
            "domains": self.domains,
            "login_key_source": self.login_key_source,
        }


@dataclass
class Config:
    path: Path
    settings: Settings
    accounts: list[Account]
    da_servers: dict[str, DAServer]

    def account(self, ref: str | None) -> Account:
        if not ref:
            if self.settings.default_account:
                ref = self.settings.default_account
            elif len(self.accounts) == 1:
                return self.accounts[0]
            else:
                raise ConfigError(
                    "account is required (several accounts configured): "
                    + ", ".join(a.address for a in self.accounts)
                )
        key = ref.strip().lower()
        for acc in self.accounts:
            if acc.name.lower() == key or acc.address.lower() == key:
                return acc
        raise ConfigError(f"unknown account {ref!r}; call list_accounts")

    def da_server_for(self, domain: str, server: str | None = None) -> DAServer:
        if server:
            if server not in self.da_servers:
                raise ConfigError(f"unknown DirectAdmin server {server!r}")
            srv = self.da_servers[server]
            if srv.domains and domain.lower() not in srv.domains:
                raise ConfigError(f"domain {domain} is not in the allowed domains of server {server}")
            return srv
        matches = [s for s in self.da_servers.values() if domain.lower() in s.domains]
        if len(matches) == 1:
            return matches[0]
        unscoped = [s for s in self.da_servers.values() if not s.domains]
        if not matches and len(unscoped) == 1:
            return unscoped[0]
        if not self.da_servers:
            raise ConfigError("no [da_servers.*] section in the config")
        raise ConfigError(f"no unique DirectAdmin server for domain {domain}; pass server=")


def _expand(p: str | Path) -> Path:
    return Path(os.path.expandvars(str(p))).expanduser()


def _check_no_secrets(table: dict, where: str) -> None:
    for k in table:
        if k.lower() in _SECRET_KEYS:
            raise ConfigError(
                f"{where} contains a '{k}' key. Secrets must not live in the config file; "
                "store them in the keyring (damail.py add-account / set-da-key) or use *_env."
            )


def _security(value: str, host: str, where: str) -> str:
    value = str(value).lower()
    if value not in _SECURITY_CHOICES:
        raise ConfigError(f"{where}: security must be one of {sorted(_SECURITY_CHOICES)}")
    if value == "plain" and host not in _LOCAL_HOSTS:
        raise ConfigError(f"{where}: unencrypted connections are only allowed to localhost")
    return value


_ADDR_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$|^[A-Za-z0-9._%+\-]+@localhost$")


def _read_signature(value, config_path: Path, where: str) -> str:
    """HTML signature file, absolute or relative to the config file. Scripts are refused."""
    if not value:
        return ""
    p = Path(str(value)).expanduser()
    if not p.is_absolute():
        p = config_path.parent / p
    if not p.is_file():
        raise ConfigError(f"{where}: signature_html_file not found: {p}")
    html = p.read_text(encoding="utf-8")
    if "<script" in html.lower():
        raise ConfigError(f"{where}: signature_html_file must not contain <script>")
    return html.strip()


def load_config(path: Path | None = None) -> Config:
    path = path or default_config_path()
    if not path.exists():
        raise ConfigError(
            f"config file not found: {path}. Copy config.example.toml there and run "
            "'damail.py add-account'."
        )
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {path}: {exc}") from exc

    s = raw.get("settings", {})
    _check_no_secrets(s, "[settings]")
    state_dir = _expand(s.get("state_dir", default_state_dir()))
    sandbox = _expand(s.get("sandbox_dir", state_dir / "attachments"))
    roots = [_expand(r) for r in s.get("attachment_roots", [])] or [sandbox, state_dir / "outbox"]
    settings = Settings(
        state_dir=state_dir,
        sandbox_dir=sandbox,
        audit_log=_expand(s.get("audit_log", state_dir / "audit.log")),
        attachment_roots=roots,
        send_per_minute=int(s.get("send_per_minute", 5)),
        send_per_hour=int(s.get("send_per_hour", 30)),
        send_per_day=int(s.get("send_per_day", 100)),
        max_recipients=int(s.get("max_recipients", 25)),
        allow_direct_send=bool(s.get("allow_direct_send", False)),
        max_attachment_mb=int(s.get("max_attachment_mb", 25)),
        default_account=s.get("default_account"),
    )

    accounts: list[Account] = []
    seen: set[str] = set()
    for i, a in enumerate(raw.get("accounts", [])):
        where = f"[[accounts]] #{i + 1}"
        _check_no_secrets(a, where)
        address = str(a.get("address", "")).strip()
        if not _ADDR_RE.match(address):
            raise ConfigError(f"{where}: invalid or missing address")
        domain = address.split("@", 1)[1].lower()
        imap_host = a.get("imap_host", f"mail.{domain}")
        smtp_host = a.get("smtp_host", imap_host)
        smtp_security = a.get("smtp_security")
        smtp_port = int(a.get("smtp_port", 587 if smtp_security == "starttls" else 465))
        if smtp_security is None:
            smtp_security = "starttls" if smtp_port == 587 else "ssl"
        acc = Account(
            name=str(a.get("name", address)),
            address=address,
            display_name=str(a.get("display_name", "")),
            imap_host=imap_host,
            imap_port=int(a.get("imap_port", 993)),
            imap_security=_security(a.get("imap_security", "ssl"), imap_host, where),
            smtp_host=smtp_host,
            smtp_port=smtp_port,
            smtp_security=_security(smtp_security, smtp_host, where),
            username=str(a.get("username", address)),
            password_source=str(a.get("password_source", "keyring")),
            password_env=a.get("password_env"),
            keyring_user=a.get("keyring_user"),
            drafts_folder=a.get("drafts_folder"),
            sent_folder=a.get("sent_folder"),
            trash_folder=a.get("trash_folder"),
            junk_folder=a.get("junk_folder"),
            archive_folder=a.get("archive_folder"),
            save_sent=bool(a.get("save_sent", True)),
            da_server=a.get("da_server"),
            signature_text=str(a.get("signature_text", "")).strip("\n"),
            signature_html=_read_signature(a.get("signature_html_file"), path, where),
        )
        if acc.password_source not in {"keyring", "env"}:
            raise ConfigError(f"{where}: password_source must be 'keyring' or 'env'")
        if acc.password_source == "env" and not acc.password_env:
            raise ConfigError(f"{where}: password_source='env' needs password_env")
        if acc.name.lower() in seen or acc.address.lower() in seen:
            raise ConfigError(f"{where}: duplicate account name/address {acc.name}")
        seen.update({acc.name.lower(), acc.address.lower()})
        accounts.append(acc)

    servers: dict[str, DAServer] = {}
    for name, d in raw.get("da_servers", {}).items():
        where = f"[da_servers.{name}]"
        _check_no_secrets(d, where)
        url = str(d.get("url", "")).rstrip("/")
        if not url.startswith("https://"):
            raise ConfigError(f"{where}: url must be https://")
        srv = DAServer(
            name=name,
            url=url,
            username=str(d.get("username", "")),
            domains=[x.lower() for x in d.get("domains", [])],
            login_key_source=str(d.get("login_key_source", "keyring")),
            login_key_env=d.get("login_key_env"),
            verify_tls=bool(d.get("verify_tls", True)),
            timeout=float(d.get("timeout", 20)),
        )
        if not srv.username:
            raise ConfigError(f"{where}: username is required")
        servers[name] = srv

    return Config(path=path, settings=settings, accounts=accounts, da_servers=servers)
