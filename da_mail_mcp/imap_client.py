"""Thin, safe wrapper over imaplib for DirectAdmin (Dovecot) mailboxes."""

from __future__ import annotations

import base64
import imaplib
import re
import ssl
import time
from contextlib import contextmanager
from datetime import date, datetime

from .config import Account
from .credentials import get_account_password

IMAP_TIMEOUT = 30           # connecting
IMAP_TRANSFER_TIMEOUT = 180 # after login: large drafts (attachments) on slow uplinks

SPECIAL_ALIASES = {
    "inbox": "inbox",
    "drafts": "\\Drafts",
    "draft": "\\Drafts",
    "sent": "\\Sent",
    "trash": "\\Trash",
    "deleted": "\\Trash",
    "junk": "\\Junk",
    "spam": "\\Junk",
    "archive": "\\Archive",
}
_FALLBACK_NAMES = {
    "\\Drafts": ["Drafts", "Draft"],
    "\\Sent": ["Sent", "Sent Items", "Sent Messages"],
    "\\Trash": ["Trash", "Deleted Items", "Deleted Messages"],
    "\\Junk": ["Junk", "Spam", "Junk E-mail"],
    "\\Archive": ["Archive", "Archives"],
}
_ACCOUNT_FIELD = {
    "\\Drafts": "drafts_folder",
    "\\Sent": "sent_folder",
    "\\Trash": "trash_folder",
    "\\Junk": "junk_folder",
    "\\Archive": "archive_folder",
}


class ImapError(Exception):
    pass


# ---------------------------------------------------------------- utf-7 names

def utf7_encode(s: str) -> str:
    out: list[str] = []
    buf: list[str] = []

    def flush() -> None:
        if buf:
            b = "".join(buf).encode("utf-16-be")
            out.append("&" + base64.b64encode(b).decode().rstrip("=").replace("/", ",") + "-")
            buf.clear()

    for ch in s:
        if 0x20 <= ord(ch) <= 0x7E:
            flush()
            out.append("&-" if ch == "&" else ch)
        else:
            buf.append(ch)
    flush()
    return "".join(out)


def utf7_decode(s: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "&":
            j = s.find("-", i)
            if j == -1:
                out.append(s[i:])
                break
            if j == i + 1:
                out.append("&")
            else:
                chunk = s[i + 1 : j].replace(",", "/")
                chunk += "=" * (-len(chunk) % 4)
                try:
                    out.append(base64.b64decode(chunk).decode("utf-16-be"))
                except Exception:
                    out.append(s[i : j + 1])
            i = j + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def quote(s: str | bytes) -> bytes:
    if isinstance(s, str):
        s = s.encode("utf-8")
    if b"\r" in s or b"\n" in s:
        raise ImapError("newline not allowed in IMAP string")
    return b'"' + s.replace(b"\\", b"\\\\").replace(b'"', b'\\"') + b'"'


def qfolder(name: str) -> bytes:
    return quote(utf7_encode(name))


def uid_set(uids: list[int]) -> str:
    if not uids:
        raise ImapError("no message uids given")
    clean = sorted({int(u) for u in uids})
    if any(u <= 0 for u in clean):
        raise ImapError("uids must be positive integers")
    return ",".join(str(u) for u in clean)


_LIST_RE = re.compile(rb'^\((?P<flags>[^)]*)\)\s+(?P<delim>"(?:[^"\\]|\\.)*"|NIL)\s+(?P<name>.*)$')
_FETCH_UID = re.compile(rb"UID (\d+)")
_FETCH_FLAGS = re.compile(rb"FLAGS \(([^)]*)\)")
_APPENDUID = re.compile(rb"APPENDUID \d+ (\d+)")
_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def imap_date(value: str) -> str:
    """'2026-11-03' -> '03-Nov-2026'."""
    try:
        d = date.fromisoformat(value[:10])
    except ValueError as exc:
        raise ImapError(f"dates must be YYYY-MM-DD, got {value!r}") from exc
    return f"{d.day:02d}-{_MONTHS[d.month - 1]}-{d.year}"


def _unquote(b: bytes) -> str:
    s = b.decode("utf-8", "replace").strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return s


class ImapSession:
    def __init__(self, acc: Account, conn: imaplib.IMAP4):
        self.acc = acc
        self.conn = conn
        self._folders: list[dict] | None = None
        self.selected: str | None = None
        self._caps: set[str] | None = None

    # -- low level
    def _ok(self, typ: str, data, what: str):
        if typ != "OK":
            detail = b" ".join(d for d in data if isinstance(d, bytes)).decode("utf-8", "replace")
            raise ImapError(f"{what} failed: {detail[:300]}")
        return data

    @property
    def capabilities(self) -> set[str]:
        """Post-login capabilities. Dovecot only lists MOVE/UIDPLUS/SPECIAL-USE after login,
        and imaplib keeps the pre-login list, so ask again once."""
        if self._caps is None:
            caps = {c.upper() for c in self.conn.capabilities}
            try:
                typ, data = self.conn.capability()
                if typ == "OK" and data and isinstance(data[0], bytes):
                    caps |= {c.upper() for c in data[0].decode("ascii", "replace").split()}
            except imaplib.IMAP4.error:
                pass
            self._caps = caps
        return self._caps

    # -- folders
    def list_folders(self) -> list[dict]:
        if self._folders is not None:
            return self._folders
        typ, data = "NO", []
        if {"SPECIAL-USE", "LIST-EXTENDED"} <= self.capabilities:
            try:
                typ, data = self.conn._simple_command("LIST", '""', '"*"', "RETURN", "(SPECIAL-USE)")
                typ, data = self.conn._untagged_response(typ, data, "LIST")
            except imaplib.IMAP4.error:
                typ = "NO"
        if typ != "OK":
            typ, data = self.conn.list('""', '"*"')
        self._ok(typ, data, "LIST")
        folders = []
        items = []
        i = 0
        while i < len(data):  # names may arrive as literals (tuples)
            d = data[i]
            if d is None:
                i += 1
                continue
            if isinstance(d, tuple):
                items.append(d[0] + b'"' + d[1].replace(b'"', b'\\"') + b'"')
            else:
                items.append(d)
            i += 1
        for line in items:
            m = _LIST_RE.match(line)
            if not m:
                continue
            flags = m.group("flags").decode().split()
            delim = m.group("delim")
            name = utf7_decode(_unquote(m.group("name")))
            special = next((f for f in flags if f in _FALLBACK_NAMES), None)
            folders.append(
                {
                    "name": name,
                    "delimiter": None if delim == b"NIL" else _unquote(delim),
                    "flags": flags,
                    "special_use": special,
                    "selectable": "\\Noselect" not in flags and "\\NonExistent" not in flags,
                }
            )
        self._folders = folders
        return folders

    def resolve_folder(self, name: str | None) -> str:
        if not name:
            return "INBOX"
        alias = SPECIAL_ALIASES.get(name.strip().lower())
        if alias == "inbox":
            return "INBOX"
        folders = self.list_folders()
        names = {f["name"] for f in folders}
        if name in names:
            return name
        if alias:
            configured = getattr(self.acc, _ACCOUNT_FIELD[alias])
            if configured:
                return configured
            for f in folders:
                if f["special_use"] == alias:
                    return f["name"]
            lower = {n.lower(): n for n in names}
            for base in _FALLBACK_NAMES[alias]:
                for cand in (base, f"INBOX.{base}", f"INBOX/{base}"):
                    if cand.lower() in lower:
                        return lower[cand.lower()]
            raise ImapError(f"no {alias[1:]} folder found on {self.acc.address}; set {_ACCOUNT_FIELD[alias]} in config")
        ci = [n for n in names if n.lower() == name.lower()]
        if len(ci) == 1:
            return ci[0]
        raise ImapError(f"folder {name!r} not found; call list_folders")

    def select(self, folder: str, readonly: bool = True) -> str:
        real = self.resolve_folder(folder)
        typ, data = self.conn.select(qfolder(real).decode("ascii"), readonly=readonly)
        self._ok(typ, data, f"SELECT {real}")
        self.selected = real
        return real

    def status(self, folder: str) -> dict:
        typ, data = self.conn.status(qfolder(folder).decode("ascii"), "(MESSAGES UNSEEN)")
        self._ok(typ, data, "STATUS")
        line = data[0] if data and isinstance(data[0], bytes) else b""
        msgs = re.search(rb"MESSAGES (\d+)", line)
        unseen = re.search(rb"UNSEEN (\d+)", line)
        return {"messages": int(msgs.group(1)) if msgs else None, "unseen": int(unseen.group(1)) if unseen else None}

    # -- search / fetch
    def search(self, criteria: list[bytes]) -> list[int]:
        args: list[bytes] = list(criteria) or [b"ALL"]
        if any(any(b > 127 for b in c) for c in args):
            args = [b"CHARSET", b"UTF-8"] + args
        typ, data = self.conn.uid("SEARCH", *args)
        self._ok(typ, data, "SEARCH")
        uids: list[int] = []
        for d in data:
            if isinstance(d, bytes):
                uids.extend(int(x) for x in d.split() if x.isdigit())
        return sorted(set(uids))

    def fetch(self, uids: list[int], partial: int | None = None) -> list[tuple[int, list[str], bytes]]:
        """Return [(uid, flags, raw_bytes)] without setting \\Seen."""
        if not uids:
            return []
        part = f"BODY.PEEK[]<0.{partial}>" if partial else "BODY.PEEK[]"
        typ, data = self.conn.uid("FETCH", uid_set(uids), f"(UID FLAGS {part})")
        self._ok(typ, data, "FETCH")
        results: dict[int, tuple[list[str], bytes]] = {}
        i = 0
        while i < len(data):
            item = data[i]
            if isinstance(item, tuple):
                meta = item[0]
                raw = item[1]
                if i + 1 < len(data) and isinstance(data[i + 1], bytes):
                    meta += data[i + 1]
                    i += 1
                m = _FETCH_UID.search(meta)
                if m:
                    f = _FETCH_FLAGS.search(meta)
                    flags = f.group(1).decode().split() if f else []
                    results[int(m.group(1))] = (flags, raw)
            i += 1
        return [(u, results[u][0], results[u][1]) for u in sorted(results)]

    def fetch_one(self, uid: int) -> tuple[list[str], bytes]:
        got = self.fetch([uid])
        if not got:
            raise ImapError(f"message uid {uid} not found in {self.selected}")
        return got[0][1], got[0][2]

    # -- changes
    def store(self, uids: list[int], op: str, flags: str) -> None:
        typ, data = self.conn.uid("STORE", uid_set(uids), f"{op}FLAGS.SILENT", f"({flags})")
        self._ok(typ, data, "STORE")

    def move(self, uids: list[int], dest: str) -> bool:
        """Returns False if the originals could only be flagged \\Deleted (no MOVE/UIDPLUS)."""
        dest_q = qfolder(dest).decode("ascii")
        if "MOVE" in self.capabilities:
            typ, data = self.conn.uid("MOVE", uid_set(uids), dest_q)
            self._ok(typ, data, "MOVE")
            return True
        typ, data = self.conn.uid("COPY", uid_set(uids), dest_q)
        self._ok(typ, data, "COPY")
        return self.expunge(uids)

    def expunge(self, uids: list[int]) -> bool:
        """Delete exactly these messages. Returns False if they could only be flagged \\Deleted."""
        self.store(uids, "+", "\\Deleted")
        if "UIDPLUS" in self.capabilities:
            typ, data = self.conn.uid("EXPUNGE", uid_set(uids))
        else:
            # Plain EXPUNGE removes every \Deleted message in the folder: only run it
            # when nothing else is pending deletion.
            others = set(self.search([b"DELETED"])) - {int(u) for u in uids}
            if others:
                return False
            typ, data = self.conn.expunge()
        self._ok(typ, data, "EXPUNGE")
        return True

    def append(self, folder: str, raw: bytes, flags: str = "") -> int | None:
        typ, data = self.conn.append(
            qfolder(folder).decode("ascii"), f"({flags})" if flags else None, imaplib.Time2Internaldate(time.time()), raw
        )
        self._ok(typ, data, f"APPEND {folder}")
        for d in data:
            if isinstance(d, bytes):
                m = _APPENDUID.search(d)
                if m:
                    return int(m.group(1))
        return None

    def find_by_message_id(self, message_id: str) -> list[int]:
        return self.search([b"HEADER", b"Message-ID", quote(message_id)])


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


@contextmanager
def imap_session(acc: Account, password: str | None = None):
    password = password if password is not None else get_account_password(acc)
    try:
        if acc.imap_security == "ssl":
            conn: imaplib.IMAP4 = imaplib.IMAP4_SSL(acc.imap_host, acc.imap_port, ssl_context=_ssl_context(), timeout=IMAP_TIMEOUT)
        else:
            conn = imaplib.IMAP4(acc.imap_host, acc.imap_port, timeout=IMAP_TIMEOUT)
            if acc.imap_security == "starttls":
                conn.starttls(ssl_context=_ssl_context())
    except (OSError, imaplib.IMAP4.error) as exc:
        raise ImapError(f"cannot connect to IMAP {acc.imap_host}:{acc.imap_port}: {exc}") from exc
    try:
        conn.sock.settimeout(IMAP_TRANSFER_TIMEOUT)
    except Exception:
        pass
    try:
        try:
            conn.login(acc.username, password)
        except imaplib.IMAP4.error as exc:
            raise ImapError(f"IMAP login failed for {acc.username}: {exc}") from None
        yield ImapSession(acc, conn)
    finally:
        try:
            conn.logout()
        except Exception:
            pass


def build_search(
    query: str | None = None,
    from_: str | None = None,
    to: str | None = None,
    subject: str | None = None,
    since: str | None = None,
    before: str | None = None,
    unread: bool | None = None,
    flagged: bool | None = None,
) -> list[bytes]:
    c: list[bytes] = [b"UNDELETED"]
    if query:
        c += [b"TEXT", quote(query)]
    if from_:
        c += [b"FROM", quote(from_)]
    if to:
        c += [b"TO", quote(to)]
    if subject:
        c += [b"SUBJECT", quote(subject)]
    if since:
        c += [b"SINCE", imap_date(since).encode()]
    if before:
        c += [b"BEFORE", imap_date(before).encode()]
    if unread is True:
        c.append(b"UNSEEN")
    elif unread is False:
        c.append(b"SEEN")
    if flagged is True:
        c.append(b"FLAGGED")
    elif flagged is False:
        c.append(b"UNFLAGGED")
    return c


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")
