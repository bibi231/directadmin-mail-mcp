"""A small in-process IMAP4rev1 server (plaintext, localhost) for tests.

Implements the subset that da_mail_mcp uses: CAPABILITY, LOGIN, LOGOUT, NOOP,
LIST (with RETURN (SPECIAL-USE)), SELECT/EXAMINE, STATUS, APPEND (synchronising
literals), CLOSE, EXPUNGE and UID SEARCH/FETCH/STORE/COPY/MOVE/EXPUNGE.
"""

from __future__ import annotations

import re
import socketserver
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser

MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}


@dataclass
class Msg:
    uid: int
    raw: bytes
    flags: set[str] = field(default_factory=set)
    internaldate: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class Folder:
    name: str
    special: str | None = None
    msgs: list[Msg] = field(default_factory=list)
    uidnext: int = 1
    uidvalidity: int = 1


class Str(str):
    """A quoted string token."""


class Store:
    def __init__(self):
        self.lock = threading.RLock()
        self.folders: dict[str, Folder] = {}
        for name, special in [
            ("INBOX", None),
            ("INBOX.Drafts", "\\Drafts"),
            ("INBOX.Sent", "\\Sent"),
            ("INBOX.Trash", "\\Trash"),
            ("INBOX.Junk", "\\Junk"),
            ("INBOX.Archive", "\\Archive"),
            ("INBOX.Entw&APw-rfe", None),  # "Entwürfe" in modified UTF-7
        ]:
            self.folders[name] = Folder(name, special)

    def add(self, folder: str, raw: bytes, flags=(), internaldate: datetime | None = None) -> int:
        with self.lock:
            f = self.folders[folder]
            uid = f.uidnext
            f.uidnext += 1
            f.msgs.append(Msg(uid, raw, set(flags), internaldate or datetime.now(timezone.utc)))
            return uid


def _parse_set(spec: str, maxval: int) -> set[int]:
    out: set[int] = set()
    for part in spec.split(","):
        if ":" in part:
            a, b = part.split(":", 1)
            a = maxval if a == "*" else int(a)
            b = maxval if b == "*" else int(b)
            lo, hi = sorted((a, b))
            out.update(range(lo, hi + 1))
        else:
            out.add(maxval if part == "*" else int(part))
    return out


def tokenize(s: str, literals: list[bytes]):
    """Parse IMAP arguments into nested lists. Literal placeholders become bytes."""
    pos = 0
    stack: list[list] = [[]]
    while pos < len(s):
        c = s[pos]
        if c == " ":
            pos += 1
        elif c == "(":
            stack.append([])
            pos += 1
        elif c == ")":
            done = stack.pop()
            stack[-1].append(done)
            pos += 1
        elif c == '"':
            pos += 1
            buf = []
            while s[pos] != '"':
                if s[pos] == "\\":
                    pos += 1
                buf.append(s[pos])
                pos += 1
            pos += 1
            stack[-1].append(Str("".join(buf)))
        elif c == "\x00":
            end = s.index("\x00", pos + 1)
            stack[-1].append(literals[int(s[pos + 1 : end])])
            pos = end + 1
        else:
            m = re.match(r"[^\s()\"]+(\[[^\]]*\](<[\d.]+>)?)?", s[pos:])
            tok = m.group(0)
            # BODY[HEADER.FIELDS (A B)] contains spaces and parens inside brackets
            if "[" in tok and "]" not in tok:
                end = s.index("]", pos)
                m2 = re.match(r"\](<[\d.]+>)?", s[end:])
                tok = s[pos : end + len(m2.group(0))]
            stack[-1].append(tok)
            pos += len(tok)
    return stack[0]


def _hdr(msg, name):
    try:
        return " ".join(str(v) for v in msg.get_all(name, []))
    except Exception:
        return ""


def _body(msg) -> str:
    texts = []
    for part in msg.walk():
        if part.get_content_type().startswith("text/"):
            try:
                texts.append(part.get_content())
            except Exception:
                pass
    return "\n".join(texts)


def _date(tok: str):
    d, m, y = tok.split("-")
    return datetime(int(y), MONTHS[m.capitalize()], int(d)).date()


class Handler(socketserver.StreamRequestHandler):
    server: "FakeImapServer"

    def send(self, line: str | bytes):
        if isinstance(line, str):
            line = line.encode("utf-8")
        self.wfile.write(line + b"\r\n")

    def handle(self):
        self.selected: Folder | None = None
        self.readonly = False
        self.authed = False
        # Like Dovecot: a short list before login, the full list afterwards.
        self.send(f"* OK [CAPABILITY {' '.join(self.server.prelogin_capabilities)}] fake imap ready")
        while True:
            line = self.rfile.readline()
            if not line:
                return
            literals: list[bytes] = []
            text = line.rstrip(b"\r\n")
            while True:
                m = re.search(rb"\{(\d+)\+?\}$", text)
                if not m:
                    break
                n = int(m.group(1))
                if not text.endswith(b"+}"):
                    self.send("+ go ahead")
                lit = self.rfile.read(n)
                literals.append(lit)
                text = text[: m.start()] + b"\x00" + str(len(literals) - 1).encode() + b"\x00"
                rest = self.rfile.readline().rstrip(b"\r\n")
                text += rest
            s = text.decode("utf-8", "replace")
            self.server.log.append(s if "LOGIN" not in s.upper() else "LOGIN ***")
            parts = s.split(" ", 2)
            if len(parts) < 2:
                self.send("* BAD empty")
                continue
            tag, cmd = parts[0], parts[1].upper()
            args = tokenize(parts[2], literals) if len(parts) > 2 else []
            try:
                if self.dispatch(tag, cmd, args) == "BYE":
                    return
            except Exception as exc:  # pragma: no cover - debugging aid
                self.send(f"{tag} BAD {type(exc).__name__}: {exc}")

    # ----------------------------------------------------------------- commands
    def dispatch(self, tag, cmd, args):
        st = self.server.store
        if cmd == "CAPABILITY":
            caps = self.server.capabilities if self.authed else self.server.prelogin_capabilities
            self.send("* CAPABILITY " + " ".join(caps))
            self.send(f"{tag} OK done")
        elif cmd == "NOOP":
            self.send(f"{tag} OK noop")
        elif cmd == "LOGIN":
            user, pw = str(args[0]), str(args[1])
            if self.server.users.get(user) == pw:
                self.authed = True
                self.send(f"{tag} OK logged in")
            else:
                self.send(f"{tag} NO [AUTHENTICATIONFAILED] Authentication failed.")
        elif cmd == "LOGOUT":
            self.send("* BYE bye")
            self.send(f"{tag} OK logout")
            return "BYE"
        elif not self.authed:
            self.send(f"{tag} NO not authenticated")
        elif cmd == "LIST":
            with st.lock:
                for f in st.folders.values():
                    flags = ["\\HasNoChildren"] + ([f.special] if f.special else [])
                    self.send(f'* LIST ({" ".join(flags)}) "." "{f.name}"')
            self.send(f"{tag} OK list")
        elif cmd in ("SELECT", "EXAMINE"):
            name = str(args[0])
            f = st.folders.get(name)
            if not f:
                self.send(f"{tag} NO no such mailbox")
                return
            self.selected, self.readonly = f, cmd == "EXAMINE"
            self.send(f"* {len(f.msgs)} EXISTS")
            self.send("* 0 RECENT")
            self.send(f"* OK [UIDVALIDITY {f.uidvalidity}] ok")
            self.send(f"* OK [UIDNEXT {f.uidnext}] ok")
            self.send(f"{tag} OK [{'READ-ONLY' if self.readonly else 'READ-WRITE'}] selected")
        elif cmd == "STATUS":
            f = st.folders.get(str(args[0]))
            if not f:
                self.send(f"{tag} NO no such mailbox")
                return
            unseen = sum(1 for m in f.msgs if "\\Seen" not in m.flags)
            self.send(f'* STATUS "{f.name}" (MESSAGES {len(f.msgs)} UNSEEN {unseen})')
            self.send(f"{tag} OK status")
        elif cmd == "APPEND":
            name = str(args[0])
            f = st.folders.get(name)
            if not f:
                self.send(f"{tag} NO [TRYCREATE] no such mailbox")
                return
            flags = next((a for a in args[1:] if isinstance(a, list)), [])
            raw = next(a for a in args if isinstance(a, bytes))
            uid = st.add(name, raw, flags)
            code = f"[APPENDUID {f.uidvalidity} {uid}] " if "UIDPLUS" in self.server.capabilities else ""
            self.send(f"{tag} OK {code}append done")
        elif cmd == "CLOSE":
            self.selected = None
            self.send(f"{tag} OK closed")
        elif cmd == "EXPUNGE":
            self._expunge(None)
            self.send(f"{tag} OK expunged")
        elif cmd == "UID":
            sub = str(args[0]).upper()
            self.uid_command(tag, sub, args[1:])
        else:
            self.send(f"{tag} BAD unknown command {cmd}")

    def _expunge(self, only: set[int] | None):
        f = self.selected
        with self.server.store.lock:
            keep = []
            removed = 0
            for i, m in enumerate(list(f.msgs)):
                if "\\Deleted" in m.flags and (only is None or m.uid in only):
                    self.send(f"* {i + 1 - removed} EXPUNGE")
                    removed += 1
                else:
                    keep.append(m)
            f.msgs = keep

    def uid_command(self, tag, sub, args):
        f = self.selected
        if f is None:
            self.send(f"{tag} NO no mailbox selected")
            return
        maxuid = max((m.uid for m in f.msgs), default=0)
        if sub == "SEARCH":
            if args and str(args[0]).upper() == "CHARSET":
                args = args[2:]
            pred = self._parse_search(list(args))
            hits = [m.uid for m in f.msgs if pred(m)]
            self.send("* SEARCH" + "".join(f" {u}" for u in hits))
            self.send(f"{tag} OK search")
            return
        uids = _parse_set(str(args[0]), maxuid)
        targets = [(i + 1, m) for i, m in enumerate(f.msgs) if m.uid in uids]
        if sub == "FETCH":
            items = args[1] if isinstance(args[1], list) else [args[1]]
            for seq, m in targets:
                self._fetch_one(seq, m, [str(x) for x in items])
            self.send(f"{tag} OK fetch")
        elif sub == "STORE":
            if self.readonly:
                self.send(f"{tag} NO read-only")
                return
            op, flags = str(args[1]).upper(), {str(x) for x in args[2]}
            for _, m in targets:
                if op.startswith("+"):
                    m.flags |= flags
                elif op.startswith("-"):
                    m.flags -= flags
                else:
                    m.flags = set(flags)
            self.send(f"{tag} OK store")
        elif sub in ("COPY", "MOVE"):
            if sub == "MOVE" and "MOVE" not in self.server.capabilities:
                self.send(f"{tag} BAD MOVE not supported")
                return
            dest = self.server.store.folders.get(str(args[1]))
            if not dest:
                self.send(f"{tag} NO [TRYCREATE] no such mailbox")
                return
            for _, m in targets:
                self.server.store.add(dest.name, m.raw, m.flags - {"\\Deleted"}, m.internaldate)
            if sub == "MOVE":
                with self.server.store.lock:
                    f.msgs = [m for m in f.msgs if m.uid not in uids]
            self.send(f"{tag} OK {sub.lower()} done")
        elif sub == "EXPUNGE":
            self._expunge(uids)
            self.send(f"{tag} OK expunged")
        else:
            self.send(f"{tag} BAD unknown UID command")

    def _fetch_one(self, seq: int, m: Msg, items: list[str]):
        parts: list[bytes] = []
        literal: tuple[str, bytes] | None = None
        for it in items:
            u = it.upper()
            if u == "UID":
                parts.append(f"UID {m.uid}".encode())
            elif u == "FLAGS":
                pass  # appended at the end so it follows the literal (tests the client parser)
            elif u == "INTERNALDATE":
                parts.append(f'INTERNALDATE "{m.internaldate.strftime("%d-%b-%Y %H:%M:%S +0000")}"'.encode())
            elif u == "RFC822.SIZE":
                parts.append(f"RFC822.SIZE {len(m.raw)}".encode())
            elif u.startswith("BODY[]") or u.startswith("BODY.PEEK[]") or u == "RFC822":
                data = m.raw
                key = "BODY[]"
                pm = re.search(r"<(\d+)\.(\d+)>$", u)
                if pm:
                    start, length = int(pm.group(1)), int(pm.group(2))
                    data = data[start : start + length]
                    key = f"BODY[]<{start}>"
                if ".PEEK" not in u and not self.readonly:
                    m.flags.add("\\Seen")
                literal = (key, data)
        head = f"* {seq} FETCH (".encode() + b" ".join(parts)
        flags = f"FLAGS ({' '.join(sorted(m.flags))})".encode()
        if literal:
            key, data = literal
            self.wfile.write(head + f" {key} {{{len(data)}}}\r\n".encode() + data + b" " + flags + b")\r\n")
        else:
            self.send(head + b" " + flags + b")")

    # ----------------------------------------------------------------- search
    def _parse_search(self, toks: list):
        preds = []
        while toks:
            preds.append(self._key(toks))
        return lambda m: all(p(m) for p in preds)

    def _key(self, toks: list):
        t = toks.pop(0)
        if isinstance(t, list):
            inner = self._parse_search(list(t))
            return inner
        k = str(t).upper()
        P = lambda m: BytesParser(policy=policy.default).parsebytes(m.raw)  # noqa: E731
        simple = {
            "ALL": lambda m: True,
            "SEEN": lambda m: "\\Seen" in m.flags,
            "UNSEEN": lambda m: "\\Seen" not in m.flags,
            "FLAGGED": lambda m: "\\Flagged" in m.flags,
            "UNFLAGGED": lambda m: "\\Flagged" not in m.flags,
            "DELETED": lambda m: "\\Deleted" in m.flags,
            "UNDELETED": lambda m: "\\Deleted" not in m.flags,
            "DRAFT": lambda m: "\\Draft" in m.flags,
        }
        if k in simple:
            return simple[k]
        if k in ("FROM", "TO", "CC", "SUBJECT", "BCC"):
            v = str(toks.pop(0)).lower()
            return lambda m: v in _hdr(P(m), k.capitalize() if k != "CC" else "Cc").lower()
        if k == "HEADER":
            name, v = str(toks.pop(0)), str(toks.pop(0)).lower()
            return lambda m: v in _hdr(P(m), name).lower() and _hdr(P(m), name) != ""
        if k == "BODY":
            v = str(toks.pop(0)).lower()
            return lambda m: v in _body(P(m)).lower()
        if k == "TEXT":
            v = str(toks.pop(0)).lower()
            return lambda m: v in (m.raw.decode("utf-8", "replace") + _body(P(m)) + _hdr(P(m), "Subject")).lower()
        if k in ("SINCE", "BEFORE", "ON"):
            d = _date(str(toks.pop(0)))
            if k == "SINCE":
                return lambda m: m.internaldate.date() >= d
            if k == "BEFORE":
                return lambda m: m.internaldate.date() < d
            return lambda m: m.internaldate.date() == d
        if k == "OR":
            a, b = self._key(toks), self._key(toks)
            return lambda m: a(m) or b(m)
        if k == "NOT":
            a = self._key(toks)
            return lambda m: not a(m)
        if k == "UID":
            spec = str(toks.pop(0))
            return lambda m: m.uid in _parse_set(spec, m.uid)
        raise ValueError(f"unsupported search key {k}")


class FakeImapServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, users: dict[str, str], capabilities=("IMAP4rev1", "MOVE", "SPECIAL-USE", "UIDPLUS", "AUTH=PLAIN")):
        super().__init__(("127.0.0.1", 0), Handler)
        self.users = users
        self.capabilities = list(capabilities)
        self.prelogin_capabilities = ["IMAP4rev1", "LITERAL+", "AUTH=PLAIN"]
        self.store = Store()
        self.log: list[str] = []
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return self.server_address[1]

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.shutdown()
        self.server_close()
