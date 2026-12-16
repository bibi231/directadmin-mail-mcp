"""Mail operations used by the MCP tools. All methods are synchronous."""

from __future__ import annotations

import copy
import re
from email.utils import formatdate, parsedate_to_datetime

from . import render, smtp_client
from .audit import AuditLog, SendRateLimiter
from .compose import ComposeError, bare, build_message, build_reply, normalize_recipients
from .config import Account, Config
from .credentials import has_account_password
from .imap_client import ImapError, build_search, imap_session, quote

MAX_SEARCH_LIMIT = 100
SNIPPET_FETCH_BYTES = 32768
_RISKY_EXT = {
    ".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".scr",
    ".msi", ".msp", ".lnk", ".hta", ".jar", ".cpl", ".reg", ".docm", ".xlsm", ".pptm", ".iso", ".img",
}
_WIN_RESERVED = {"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)} | {f"lpt{i}" for i in range(1, 10)}


class MailError(Exception):
    pass


def safe_filename(name: str, fallback: str = "attachment") -> str:
    name = name.replace("\\", "/").split("/")[-1]
    name = re.sub(r"[^A-Za-z0-9._ ()\-]", "_", name).strip(" .")
    if not name:
        name = fallback
    stem = name.split(".")[0].lower()
    if stem in _WIN_RESERVED:
        name = "_" + name
    return name[:120]


def _sort_key(item: dict):
    try:
        return parsedate_to_datetime(item.get("_rawdate", "")).timestamp()
    except Exception:
        return 0.0


class MailService:
    def __init__(self, config: Config):
        self.config = config
        s = config.settings
        self.audit = AuditLog(s.audit_log)
        self.rate = SendRateLimiter(s.state_dir / "send_history.json", s.send_per_minute, s.send_per_hour, s.send_per_day)

    # ------------------------------------------------------------- helpers
    def _acc(self, account: str | None) -> Account:
        return self.config.account(account)

    def _session(self, acc: Account):
        return imap_session(acc)

    # ------------------------------------------------------------- reading
    def list_accounts(self) -> dict:
        return {
            "accounts": [dict(a.public_dict(), password_available=has_account_password(a)) for a in self.config.accounts],
            "da_servers": [s.public_dict() for s in self.config.da_servers.values()],
        }

    def list_folders(self, account: str | None, with_counts: bool = False) -> dict:
        acc = self._acc(account)
        with self._session(acc) as s:
            folders = s.list_folders()
            out = []
            for f in folders:
                item = {"name": f["name"], "special_use": f["special_use"], "selectable": f["selectable"]}
                if with_counts and f["selectable"]:
                    try:
                        item.update(s.status(f["name"]))
                    except ImapError:
                        pass
                out.append(item)
        self.audit.write("list_folders", account=acc.address, count=len(out))
        return {"account": acc.address, "folders": out}

    def search_messages(
        self,
        account: str | None,
        folder: str = "INBOX",
        query: str | None = None,
        from_: str | None = None,
        to: str | None = None,
        subject: str | None = None,
        since: str | None = None,
        before: str | None = None,
        unread: bool | None = None,
        flagged: bool | None = None,
        limit: int = 20,
    ) -> dict:
        acc = self._acc(account)
        limit = max(1, min(int(limit), MAX_SEARCH_LIMIT))
        criteria = build_search(query, from_, to, subject, since, before, unread, flagged)
        with self._session(acc) as s:
            real = s.select(folder, readonly=True)
            uids = s.search(criteria)
            total = len(uids)
            chosen = sorted(uids, reverse=True)[:limit]
            fetched = s.fetch(chosen, partial=SNIPPET_FETCH_BYTES)
        msgs = [render.summary(raw, uid, flags, real) for uid, flags, raw in fetched]
        msgs.sort(key=lambda m: m["uid"], reverse=True)
        self.audit.write("search_messages", account=acc.address, folder=real, matched=total, returned=len(msgs))
        return {"notice": render.UNTRUSTED_NOTICE, "account": acc.address, "folder": real, "total_matches": total, "messages": msgs}

    def get_message(self, account: str | None, uid: int, folder: str = "INBOX", max_chars: int = 20000) -> dict:
        acc = self._acc(account)
        with self._session(acc) as s:
            real = s.select(folder, readonly=True)
            flags, raw = s.fetch_one(int(uid))
        self.audit.write("get_message", account=acc.address, folder=real, uid=int(uid))
        return render.full(raw, int(uid), flags, real, max_chars=max(500, min(int(max_chars), 200000)))

    def get_thread(
        self,
        account: str | None,
        uid: int | None = None,
        folder: str = "INBOX",
        message_id: str | None = None,
        max_chars_per_message: int = 4000,
    ) -> dict:
        acc = self._acc(account)
        if not uid and not message_id:
            raise MailError("pass uid (with folder) or message_id")
        out: dict[str, dict] = {}
        with self._session(acc) as s:
            folders = [s.resolve_folder(folder)]
            for alias in ("inbox", "sent"):
                try:
                    f = s.resolve_folder(alias)
                except ImapError:
                    continue
                if f not in folders:
                    folders.append(f)
            if uid:
                s.select(folders[0], readonly=True)
                _, seed_raw = s.fetch_one(int(uid))
            else:
                seed_raw = None
                for f in folders:
                    s.select(f, readonly=True)
                    hits = s.find_by_message_id(message_id or "")
                    if hits:
                        _, seed_raw = s.fetch_one(hits[0])
                        break
                if seed_raw is None:
                    raise MailError(f"message {message_id} not found in {', '.join(folders)}")
            seed = render.parse_bytes(seed_raw)
            seed_id = render.header(seed, "Message-ID")
            ids = render.header(seed, "References").split() + render.header(seed, "In-Reply-To").split()
            if seed_id:
                ids.append(seed_id)
            ids = list(dict.fromkeys(i for i in ids if i.startswith("<")))[-20:]
            root = ids[0] if ids else None
            terms: list[list[bytes]] = [[b"HEADER", b"Message-ID", quote(i)] for i in ids]
            if root:
                terms.append([b"HEADER", b"References", quote(root)])
            if seed_id:
                terms.append([b"HEADER", b"In-Reply-To", quote(seed_id)])
            if terms:
                crit = terms[-1]
                for t in reversed(terms[:-1]):
                    crit = [b"OR"] + t + crit
                for f in folders:
                    s.select(f, readonly=True)
                    hits = s.search(crit)[-50:]
                    for huid, flags, raw in s.fetch(hits):
                        full = render.full(raw, huid, flags, f, max_chars=max_chars_per_message)
                        key = full["message_id"] or f"{f}:{huid}"
                        if key not in out:
                            full["_rawdate"] = render.header(render.parse_bytes(raw), "Date")
                            out[key] = full
            if not out:
                full = render.full(seed_raw, int(uid or 0), [], folders[0], max_chars=max_chars_per_message)
                out[full["message_id"] or "seed"] = full
        messages = sorted(out.values(), key=_sort_key)
        for m in messages:
            m.pop("_rawdate", None)
            m.pop("notice", None)
        self.audit.write("get_thread", account=acc.address, messages=len(messages))
        return {"notice": render.UNTRUSTED_NOTICE, "account": acc.address, "count": len(messages), "messages": messages}

    def download_attachment(self, account: str | None, uid: int, index: int, folder: str = "INBOX") -> dict:
        acc = self._acc(account)
        with self._session(acc) as s:
            real = s.select(folder, readonly=True)
            _, raw = s.fetch_one(int(uid))
        msg = render.parse_bytes(raw)
        try:
            name, ctype, data = render.get_attachment(msg, int(index))
        except IndexError as exc:
            raise MailError(str(exc)) from None
        limit = self.config.settings.max_attachment_mb * 1024 * 1024
        if len(data) > limit:
            raise MailError(f"attachment is larger than {self.config.settings.max_attachment_mb} MB")
        sandbox = self.config.settings.sandbox_dir.expanduser().resolve()
        target_dir = (sandbox / safe_filename(acc.address)).resolve()
        target = (target_dir / f"{int(uid)}-{int(index)}-{safe_filename(name)}").resolve()
        if sandbox not in target.parents:
            raise MailError("refusing to write outside the attachment sandbox")
        target_dir.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        self.audit.write("download_attachment", account=acc.address, folder=real, uid=int(uid), index=int(index), bytes=len(data))
        result = {"path": str(target), "filename": name, "content_type": ctype, "size": len(data)}
        if target.suffix.lower() in _RISKY_EXT:
            result["warning"] = "Executable or macro-capable file type. Do not open or run it."
        return result

    # ------------------------------------------------------------- composing
    def create_draft(
        self,
        account: str | None,
        to: list[str] | None = None,
        subject: str | None = None,
        body: str = "",
        cc: list[str] | None = None,
        bcc: list[str] | None = None,
        html_body: str | None = None,
        attachments: list[str] | None = None,
        reply_to_uid: int | None = None,
        reply_folder: str = "INBOX",
        reply_all: bool = False,
        quote_original: bool = True,
        signature: bool = True,
    ) -> dict:
        acc = self._acc(account)
        st = self.config.settings
        extra = {"html_body": html_body, "signature": signature, "attachments": attachments, "attachment_roots": st.attachment_roots, "max_attachment_mb": st.max_attachment_mb}
        try:
            with self._session(acc) as s:
                if reply_to_uid:
                    s.select(reply_folder, readonly=True)
                    _, orig = s.fetch_one(int(reply_to_uid))
                    msg = build_reply(
                        acc, orig, body, reply_all=reply_all, quote=quote_original,
                        extra_to=normalize_recipients(to), cc=normalize_recipients(cc),
                        bcc=normalize_recipients(bcc), subject=subject, **extra,
                    )
                else:
                    msg = build_message(
                        acc, to=normalize_recipients(to), subject=subject or "", body=body,
                        cc=normalize_recipients(cc), bcc=normalize_recipients(bcc), **extra,
                    )
                drafts = s.resolve_folder("drafts")
                new_uid = s.append(drafts, msg.as_bytes(), flags="\\Draft \\Seen")
                if new_uid is None:
                    s.select(drafts, readonly=True)
                    hits = s.find_by_message_id(msg["Message-ID"])
                    new_uid = hits[-1] if hits else None
        except ComposeError as exc:
            raise MailError(str(exc)) from None
        self.audit.write("create_draft", account=acc.address, folder=drafts, uid=new_uid, reply=bool(reply_to_uid))
        return {
            "draft_uid": new_uid,
            "folder": drafts,
            "message_id": msg["Message-ID"],
            "from": msg["From"],
            "to": msg.get("To", ""),
            "cc": msg.get("Cc", ""),
            "bcc": msg.get("Bcc", ""),
            "subject": msg.get("Subject", ""),
            "in_reply_to": msg.get("In-Reply-To", ""),
            "next_step": "Show the draft to the user. Only after they approve, call send_message(draft_uid=..., confirm=true).",
        }

    def send_message(
        self,
        account: str | None,
        confirm: bool = False,
        draft_uid: int | None = None,
        to: list[str] | None = None,
        subject: str | None = None,
        body: str | None = None,
        cc: list[str] | None = None,
        bcc: list[str] | None = None,
        html_body: str | None = None,
        attachments: list[str] | None = None,
        keep_draft: bool = False,
    ) -> dict:
        acc = self._acc(account)
        st = self.config.settings
        with self._session(acc) as s:
            drafts = None
            if draft_uid:
                drafts = s.select("drafts", readonly=False)
                _, raw = s.fetch_one(int(draft_uid))
                msg = render.parse_bytes(raw)
                senders = render.addresses(msg, "From")
                if [a.lower() for a in senders] != [acc.address.lower()]:
                    raise MailError(f"draft From is {senders}, not {acc.address}; refusing to send")
            else:
                if not st.allow_direct_send:
                    raise MailError(
                        "direct sending is disabled (settings.allow_direct_send=false). "
                        "Call create_draft, show it to the user, then send_message(draft_uid=..., confirm=true)."
                    )
                if not to or subject is None or body is None:
                    raise MailError("to, subject and body are required when not sending a draft")
                try:
                    msg = build_message(
                        acc, to=normalize_recipients(to), subject=subject, body=body,
                        cc=normalize_recipients(cc), bcc=normalize_recipients(bcc), html_body=html_body,
                        attachments=attachments, attachment_roots=st.attachment_roots,
                        max_attachment_mb=st.max_attachment_mb,
                    )
                except ComposeError as exc:
                    raise MailError(str(exc)) from None
            rcpts = bare([str(v) for h in ("To", "Cc", "Bcc") for v in (msg.get_all(h) or [])])
            rcpts = list(dict.fromkeys(rcpts))
            if not rcpts:
                raise MailError("the message has no recipients")
            if len(rcpts) > st.max_recipients:
                raise MailError(f"{len(rcpts)} recipients exceeds the limit of {st.max_recipients}")
            text, _ = render.body_text(msg)
            preview = {
                "from": msg.get("From", ""),
                "to": msg.get("To", ""),
                "cc": msg.get("Cc", ""),
                "bcc": msg.get("Bcc", ""),
                "subject": msg.get("Subject", ""),
                "body_preview": text[:1500],
                "attachments": [a["filename"] for a in render.attachment_list(msg)],
                "recipient_count": len(rcpts),
            }
            if confirm is not True:
                self.audit.write("send_preview", account=acc.address, draft_uid=draft_uid, recipients=rcpts)
                return {
                    "sent": False,
                    "requires_confirmation": True,
                    "preview": preview,
                    "next_step": "Show this preview to the user. Only if they explicitly approve, call again with confirm=true.",
                }
            self.rate.check()
            del msg["Date"]
            msg["Date"] = formatdate(localtime=True)
            outgoing = copy.deepcopy(msg)
            del outgoing["Bcc"]
            try:
                result = smtp_client.send(acc, outgoing, rcpts)
            except smtp_client.SmtpError as exc:
                self.audit.write("send_message", ok=False, account=acc.address, draft_uid=draft_uid, recipients=rcpts, error=str(exc))
                raise MailError(str(exc)) from None
            self.rate.record()
            self.audit.write("send_message", account=acc.address, draft_uid=draft_uid, recipients=rcpts, message_id=msg.get("Message-ID", ""), refused=result["refused"])
            saved_to = None
            notes = []
            if acc.save_sent:
                try:
                    saved_to = s.resolve_folder("sent")
                    s.append(saved_to, msg.as_bytes(), flags="\\Seen")
                except ImapError as exc:
                    notes.append(f"sent, but could not save a copy to Sent: {exc}")
            if draft_uid and not keep_draft:
                try:
                    s.select(drafts or "drafts", readonly=False)
                    s.expunge([int(draft_uid)])
                except ImapError as exc:
                    notes.append(f"sent, but could not remove the draft: {exc}")
        return {
            "sent": True,
            "message_id": msg.get("Message-ID", ""),
            "recipients": rcpts,
            "refused": result["refused"],
            "saved_to": saved_to,
            "notes": notes,
        }

    # ------------------------------------------------------------- organising
    def set_flags(self, account: str | None, folder: str, uids: list[int], flag: str, on: bool, action: str) -> dict:
        acc = self._acc(account)
        with self._session(acc) as s:
            real = s.select(folder, readonly=False)
            s.store([int(u) for u in uids], "+" if on else "-", flag)
        self.audit.write(action, account=acc.address, folder=real, uids=[int(u) for u in uids])
        return {"ok": True, "folder": real, "uids": sorted(int(u) for u in uids), "action": action}

    def move_message(self, account: str | None, uids: list[int], destination: str, folder: str = "INBOX") -> dict:
        acc = self._acc(account)
        with self._session(acc) as s:
            dest = s.resolve_folder(destination)
            real = s.select(folder, readonly=False)
            if dest == real:
                raise MailError("destination is the same as the source folder")
            removed = s.move([int(u) for u in uids], dest)
        self.audit.write("move_message", account=acc.address, folder=real, destination=dest, uids=[int(u) for u in uids])
        out = {"ok": True, "from": real, "to": dest, "uids": sorted(int(u) for u in uids)}
        if not removed:
            out["note"] = "Copied; the originals are flagged \\Deleted but not expunged (server lacks MOVE/UIDPLUS)."
        return out

