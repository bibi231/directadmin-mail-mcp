"""Human CLI for da-mail-mcp.

  python damail.py add-account --address info@example.com --display-name "Example Shop"
  python damail.py set-da-key --server da1 --url https://da1.example.net:2222 --username exampleuser --domain example.com
  python damail.py test            # IMAP login + SMTP EHLO/AUTH for every account (sends nothing)
  python damail.py test --da       # also checks DirectAdmin Login Keys
  python damail.py list

Passwords and Login Keys are read with getpass and stored in the OS keyring
(Windows Credential Manager). They are never written to the config file or printed.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from da_mail_mcp import credentials, smtp_client
from da_mail_mcp.config import ConfigError, default_config_path, load_config
from da_mail_mcp.directadmin import DirectAdminClient
from da_mail_mcp.imap_client import imap_session

HEADER = """# da-mail-mcp configuration. No passwords here: they live in the OS keyring.
# See config.example.toml in the da-mail-mcp repo for every option.

[settings]
send_per_minute = 5
send_per_hour = 30
send_per_day = 100
max_recipients = 25
allow_direct_send = false
"""


def _s(v: str) -> str:
    return json.dumps(v, ensure_ascii=False)


def _append_block(path: Path, block: str) -> None:
    """Append a TOML block, validating the result before replacing the file."""
    old = path.read_text(encoding="utf-8") if path.exists() else HEADER
    new = old.rstrip() + "\n\n" + block.strip() + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(new, encoding="utf-8")
    try:
        load_config(tmp)
    except ConfigError as exc:
        tmp.unlink(missing_ok=True)
        raise SystemExit(f"refusing to write config, it would be invalid: {exc}")
    tmp.replace(path)


def _ask_secret(label: str) -> str:
    first = getpass.getpass(f"{label}: ")
    if not first:
        raise SystemExit("empty value, nothing stored")
    second = getpass.getpass(f"{label} (again): ")
    if first != second:
        raise SystemExit("values did not match, nothing stored")
    return first


def _clipboard_secret() -> str:
    """Read a secret from the Windows clipboard (for consoles where pasting into getpass fails),
    then clear the clipboard. The value is never printed."""
    import subprocess
    run = lambda cmd: subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True, timeout=20)
    value = run("Get-Clipboard -Raw").stdout.strip()
    if not value or any(c.isspace() for c in value) or not (8 <= len(value) <= 256):
        raise SystemExit("clipboard does not hold a single key (copy it in DirectAdmin first); nothing stored")
    run("Set-Clipboard -Value ' '")
    print(f"read a {len(value)}-character key from the clipboard and cleared the clipboard")
    return value


def cmd_add_account(a: argparse.Namespace) -> int:
    address = a.address.strip()
    if "@" not in address:
        raise SystemExit("address must be a full email address")
    domain = address.split("@", 1)[1].lower()
    path = Path(a.config) if a.config else default_config_path()
    known = set()
    if path.exists():
        try:
            known = {x.address.lower() for x in load_config(path).accounts}
        except ConfigError as exc:
            raise SystemExit(f"existing config is invalid: {exc}")
    if not a.skip_password:
        pw = _ask_secret(f"Password for {address}")
        credentials.set_mailbox_password(address, pw)
        del pw
        print(f"stored password for {address} in the OS keyring (service 'da-mail-mcp')")
    if a.no_config:
        return 0
    if address.lower() in known:
        print(f"{address} is already in {path}; config unchanged")
        return 0
    imap_host = a.imap_host or f"mail.{domain}"
    smtp_host = a.smtp_host or imap_host
    security = a.smtp_security or ("starttls" if a.smtp_port == 587 else "ssl")
    lines = [
        "[[accounts]]",
        f"name = {_s(a.name or address)}",
        f"address = {_s(address)}",
        f"display_name = {_s(a.display_name or '')}",
        f"imap_host = {_s(imap_host)}",
        f"imap_port = {a.imap_port}",
        f"smtp_host = {_s(smtp_host)}",
        f"smtp_port = {a.smtp_port}",
        f"smtp_security = {_s(security)}",
        f"username = {_s(a.username or address)}",
    ]
    if a.da_server:
        lines.append(f"da_server = {_s(a.da_server)}")
    _append_block(path, "\n".join(lines))
    print(f"added {address} to {path}")
    return 0


def cmd_set_da_key(a: argparse.Namespace) -> int:
    path = Path(a.config) if a.config else default_config_path()
    cfg = load_config(path) if path.exists() else None
    if (cfg is None or a.server not in cfg.da_servers) and not (a.url and a.username):
        raise SystemExit(f"server {a.server!r} is not in {path}; pass --url and --username to add it")
    key = _clipboard_secret() if a.from_clipboard else _ask_secret(f"DirectAdmin Login Key for {a.server}")
    credentials.set_da_login_key(a.server, key)
    del key
    print(f"stored Login Key for {a.server} in the OS keyring (service 'da-mail-mcp:directadmin')")
    if cfg is None or a.server not in cfg.da_servers:
        lines = [f"[da_servers.{a.server}]", f"url = {_s(a.url.rstrip('/'))}", f"username = {_s(a.username)}"]
        if a.domain:
            lines.append("domains = [" + ", ".join(_s(d.lower()) for d in a.domain) + "]")
        _append_block(path, "\n".join(lines))
        print(f"added [da_servers.{a.server}] to {path}")
    return 0


def cmd_test(a: argparse.Namespace) -> int:
    cfg = load_config(Path(a.config) if a.config else None)
    accounts = [cfg.account(a.account)] if a.account else cfg.accounts
    failures = 0
    for acc in accounts:
        print(f"== {acc.address}")
        try:
            with imap_session(acc) as s:
                typ, data = s.conn.select('"INBOX"', readonly=True)
                count = data[0].decode() if typ == "OK" and data and data[0] else "?"
                print(f"   IMAP {acc.imap_host}:{acc.imap_port} login OK, INBOX has {count} messages")
        except Exception as exc:
            failures += 1
            print(f"   IMAP FAIL: {exc}")
        if not a.no_smtp:
            try:
                r = smtp_client.check(acc)
                print(f"   SMTP {acc.smtp_host}:{acc.smtp_port} EHLO+AUTH OK ({len(r['features'])} extensions); nothing sent")
            except Exception as exc:
                failures += 1
                print(f"   SMTP FAIL: {exc}")
    if a.da:
        for srv in cfg.da_servers.values():
            try:
                with DirectAdminClient(srv) as c:
                    c.login_test()
                print(f"== DirectAdmin {srv.name}: Login Key OK")
            except Exception as exc:
                failures += 1
                print(f"== DirectAdmin {srv.name}: FAIL: {exc}")
    return 1 if failures else 0


def cmd_list(a: argparse.Namespace) -> int:
    path = Path(a.config) if a.config else default_config_path()
    cfg = load_config(path)
    print(f"config: {path}")
    print(f"audit log: {cfg.settings.audit_log}")
    print(f"attachment sandbox: {cfg.settings.sandbox_dir}")
    for acc in cfg.accounts:
        pw = "yes" if credentials.has_account_password(acc) else "MISSING"
        print(f"  {acc.name:<24} {acc.address:<32} imap {acc.imap_host}:{acc.imap_port} smtp {acc.smtp_host}:{acc.smtp_port} password: {pw}")
    for srv in cfg.da_servers.values():
        try:
            credentials.get_da_login_key(srv)
            key = "yes"
        except credentials.SecretError:
            key = "MISSING"
        print(f"  DA {srv.name:<21} {srv.url} user {srv.username} domains {','.join(srv.domains) or '(any)'} login key: {key}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="damail", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--config", help="config path (default ~/.secrets/da-mail.toml or $DA_MAIL_CONFIG)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("add-account", help="store a mailbox password in the keyring and add the account to the config")
    s.add_argument("--address", required=True)
    s.add_argument("--name")
    s.add_argument("--display-name")
    s.add_argument("--imap-host", help="default mail.<domain>")
    s.add_argument("--imap-port", type=int, default=993)
    s.add_argument("--smtp-host", help="default = imap host")
    s.add_argument("--smtp-port", type=int, default=465)
    s.add_argument("--smtp-security", choices=["ssl", "starttls"])
    s.add_argument("--username", help="default = address")
    s.add_argument("--da-server")
    s.add_argument("--skip-password", action="store_true", help="password already in keyring (e.g. created by da_create_mailbox)")
    s.add_argument("--no-config", action="store_true", help="only store the password")
    s.set_defaults(fn=cmd_add_account)

    s = sub.add_parser("set-da-key", help="store a DirectAdmin Login Key in the keyring (and add the server to the config)")
    s.add_argument("--server", required=True, help="short name, e.g. da1")
    s.add_argument("--url", help="e.g. https://da1.example.net:2222")
    s.add_argument("--username", help="DirectAdmin user that owns the domains")
    s.add_argument("--domain", action="append", help="allowed domain (repeatable)")
    s.add_argument("--from-clipboard", action="store_true", help="read the key from the clipboard instead of a hidden prompt, then clear the clipboard")
    s.set_defaults(fn=cmd_set_da_key)

    s = sub.add_parser("test", help="IMAP login + SMTP EHLO/AUTH check; never sends mail")
    s.add_argument("--account")
    s.add_argument("--no-smtp", action="store_true")
    s.add_argument("--da", action="store_true", help="also test DirectAdmin Login Keys")
    s.set_defaults(fn=cmd_test)

    s = sub.add_parser("list", help="show configured accounts/servers and whether secrets are stored")
    s.set_defaults(fn=cmd_list)

    a = p.parse_args(argv)
    if a.config:
        os.environ["DA_MAIL_CONFIG"] = a.config
    try:
        return a.fn(a)
    except (ConfigError, credentials.SecretError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
