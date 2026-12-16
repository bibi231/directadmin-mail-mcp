"""Build outgoing messages: new drafts, replies with threading headers and quoting."""

from __future__ import annotations

import html as _html
import mimetypes
import re
from email.message import EmailMessage
from email.utils import formatdate, getaddresses, make_msgid
from pathlib import Path

from .config import Account
from .render import addresses, body_text, header, parse_bytes


class ComposeError(Exception):
    pass


_EMAIL_RE = re.compile(r"^[^@\s<>\",;]+@[^@\s<>\",;]+\.[^@\s<>\",;]+$|^[^@\s<>\",;]+@localhost$")


def normalize_recipients(values: list[str] | str | None) -> list[str]:
    """Validate a recipient list; return 'Name <addr>' or 'addr' strings."""
    if not values:
        return []
    if isinstance(values, str):
        values = [values]
    out: list[str] = []
    for name, addr in getaddresses([v for v in values if v]):
        addr = addr.strip()
        if not _EMAIL_RE.match(addr):
            raise ComposeError(f"invalid email address: {addr!r}")
        if any(c in (name or "") for c in "\r\n"):
            raise ComposeError("newline in recipient name")
        out.append(f'"{name}" <{addr}>' if name else addr)
    return out


def bare(addrs: list[str]) -> list[str]:
    return [a.lower() for _, a in getaddresses(addrs) if a]


def reply_subject(subject: str) -> str:
    return subject if re.match(r"^\s*re\s*:", subject, re.I) else f"Re: {subject}".strip()


def quote_text(text: str, date: str, sender: str) -> str:
    quoted = "\n".join("> " + line if line else ">" for line in text.splitlines())
    return f"On {date}, {sender} wrote:\n{quoted}"


def _check_attachment_path(path: str, roots: list[Path], max_mb: int) -> Path:
    p = Path(path).expanduser().resolve()
    allowed = False
    for root in roots:
        try:
            p.relative_to(root.expanduser().resolve())
            allowed = True
            break
        except ValueError:
            continue
    if not allowed:
        raise ComposeError(
            "attachments must be inside an allowed folder ("
            + ", ".join(str(r) for r in roots)
            + "); copy the file there first"
        )
    if not p.is_file():
        raise ComposeError(f"attachment not found: {p}")
    if p.stat().st_size > max_mb * 1024 * 1024:
        raise ComposeError(f"attachment larger than {max_mb} MB: {p.name}")
    return p


def _text_to_html(text: str) -> str:
    """Plain text -> simple HTML paragraphs (used when a signature needs an HTML part)."""
    paras = [p for p in re.split(r"\n\s*\n", (text or "").strip()) if p.strip()]
    return "".join(
        '<p style="margin:0 0 12px;font:14px/1.5 Arial,Helvetica,sans-serif;color:#1d1d1f">'
        + _html.escape(p).replace("\n", "<br>") + "</p>" for p in paras
    )


def _signed(acc: Account, body: str, html_body: str | None, quoted_text: str = "", quoted_html: str = "") -> tuple[str, str | None]:
    """Body + signature (+ quoted original). Returns (text, html or None)."""
    text = (body or "").rstrip()
    if acc.signature_text:
        text = f"{text}\n\n{acc.signature_text}"
    if quoted_text:
        text = f"{text}\n\n{quoted_text}"
    html_out = html_body
    if acc.signature_html or html_body:
        html_out = (html_body or _text_to_html(body))
        if acc.signature_html:
            html_out += '<br><div class="signature">' + acc.signature_html + "</div>"
        if quoted_html:
            html_out += quoted_html
    return text + "\n", html_out


def build_message(
    acc: Account,
    to: list[str],
    subject: str,
    body: str,
    cc: list[str] | None = None,
    bcc: list[str] | None = None,
    html_body: str | None = None,
    attachments: list[str] | None = None,
    attachment_roots: list[Path] | None = None,
    max_attachment_mb: int = 25,
    in_reply_to: str | None = None,
    references: str | None = None,
    signature: bool = True,
) -> EmailMessage:
    if signature:
        body, html_body = _signed(acc, body, html_body)
    msg = EmailMessage()
    try:
        msg["From"] = acc.from_header()
        if to:
            msg["To"] = ", ".join(to)
        if cc:
            msg["Cc"] = ", ".join(cc)
        if bcc:
            msg["Bcc"] = ", ".join(bcc)
        msg["Subject"] = subject or ""
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain=acc.domain)
        if in_reply_to:
            msg["In-Reply-To"] = in_reply_to
        if references:
            msg["References"] = references
    except ValueError as exc:  # header injection attempts raise here
        raise ComposeError(f"invalid header value: {exc}") from exc
    msg.set_content(body or "")
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    for path in attachments or []:
        p = _check_attachment_path(path, attachment_roots or [], max_attachment_mb)
        ctype, _ = mimetypes.guess_type(p.name)
        maintype, subtype = (ctype or "application/octet-stream").split("/", 1)
        msg.add_attachment(p.read_bytes(), maintype=maintype, subtype=subtype, filename=p.name)
    return msg


def build_reply(
    acc: Account,
    original_raw: bytes,
    body: str,
    reply_all: bool = False,
    quote: bool = True,
    extra_to: list[str] | None = None,
    cc: list[str] | None = None,
    bcc: list[str] | None = None,
    subject: str | None = None,
    **kwargs,
) -> EmailMessage:
    orig = parse_bytes(original_raw)
    me = acc.address.lower()
    reply_to = addresses(orig, "Reply-To") or addresses(orig, "From")
    to = [a for a in reply_to if a.lower() != me]
    # Replying to our own sent message: answer the original recipients instead.
    if not to:
        to = [a for a in addresses(orig, "To") if a.lower() != me]
    cc_list = list(cc or [])
    if reply_all:
        seen = {a.lower() for a in to} | {me}
        for a in addresses(orig, "To") + addresses(orig, "Cc"):
            if a.lower() not in seen:
                cc_list.append(a)
                seen.add(a.lower())
    to = normalize_recipients(to + (extra_to or []))
    cc_list = normalize_recipients(cc_list)

    orig_id = header(orig, "Message-ID")
    refs = header(orig, "References").split()
    if orig_id and orig_id not in refs:
        refs.append(orig_id)
    quoted = ""
    if quote:
        orig_text, _ = body_text(orig)
        quoted = quote_text(orig_text, header(orig, 'Date'), header(orig, 'From'))
    quoted_html = ('<blockquote style="margin:16px 0 0;padding-left:12px;border-left:3px solid #ccc;color:#555">'
                   + _text_to_html(quoted) + "</blockquote>") if quoted else ""
    sign = kwargs.pop("signature", True)
    if sign:
        text, kwargs["html_body"] = _signed(acc, body, kwargs.get("html_body"), quoted, quoted_html)
    else:
        text = f"{body or ''}\n\n{quoted}\n" if quoted else (body or "")
    return build_message(
        acc,
        to=to,
        cc=cc_list,
        bcc=bcc,
        subject=subject or reply_subject(header(orig, "Subject")),
        body=text,
        in_reply_to=orig_id or None,
        references=" ".join(refs) or None,
        signature=False,
        **kwargs,
    )
