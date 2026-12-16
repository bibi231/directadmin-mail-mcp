"""One-off bulk import of mailbox passwords into Windows Credential Manager.

1. Open  ~/.secrets/da-mail-import.txt  (this script creates a template the first time).
2. After each address, type its password:   hello@example.net = the-password
   Leave a line blank after "=" to skip that mailbox.
3. Save, then run:   .venv\\Scripts\\python.exe import_passwords.py

Passwords go to the keyring entries da-mail-mcp reads (service "da-mail-mcp", user = address).
Nothing is printed except which addresses were stored. The file is then overwritten and deleted.
"""
import os
import sys
import tomllib
from pathlib import Path

import keyring

SERVICE = "da-mail-mcp"
CONFIG = Path(os.environ.get("DA_MAIL_CONFIG", Path.home() / ".secrets" / "da-mail.toml"))
IMPORT = Path.home() / ".secrets" / "da-mail-import.txt"


def addresses() -> list[str]:
    with CONFIG.open("rb") as f:
        cfg = tomllib.load(f)
    return [a["address"].lower() for a in cfg.get("accounts", [])]


def write_template() -> None:
    IMPORT.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# Type each password after '='. Blank = skip. This file is deleted after import.", ""]
    lines += [f"{addr} = " for addr in addresses()]
    IMPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Template written: {IMPORT}\nFill in the passwords, save, and run this script again.")


def wipe(path: Path) -> None:
    size = path.stat().st_size
    with path.open("r+b") as f:
        f.write(os.urandom(max(size, 1)))
        f.flush()
        os.fsync(f.fileno())
    path.unlink()


def main() -> int:
    if not IMPORT.exists():
        write_template()
        return 0
    known = set(addresses())
    stored, skipped, unknown = [], [], []
    for raw in IMPORT.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        addr, _, pw = line.partition("=")
        addr, pw = addr.strip().lower(), pw.strip()
        if not pw:
            skipped.append(addr)
        elif addr not in known:
            unknown.append(addr)
        else:
            keyring.set_password(SERVICE, addr, pw)
            stored.append(addr)
    wipe(IMPORT)
    print(f"Stored {len(stored)} password(s): " + ", ".join(stored))
    if skipped:
        print(f"Skipped (blank): {', '.join(skipped)}")
    if unknown:
        print(f"Not in config, ignored: {', '.join(unknown)}")
    print(f"{IMPORT.name} has been overwritten and deleted.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
