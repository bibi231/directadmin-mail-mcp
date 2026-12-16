"""Config, rendering, composition, DNS-check and utility unit tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import ROOT, make_msg

from da_mail_mcp import dnscheck
from da_mail_mcp.audit import RateLimitError, SendRateLimiter
from da_mail_mcp.compose import ComposeError, build_message, normalize_recipients, reply_subject
from da_mail_mcp.config import Account, ConfigError, load_config
from da_mail_mcp.credentials import generate_password
from da_mail_mcp.imap_client import imap_date, quote, utf7_decode, utf7_encode
from da_mail_mcp.mailbox import safe_filename
from da_mail_mcp.render import attachment_list, body_text, html_to_text, parse_bytes, summary


# ------------------------------------------------------------------ config
def test_example_config_is_valid():
    cfg = load_config(ROOT / "config.example.toml")
    addrs = [a.address for a in cfg.accounts]
    assert "info@example.com" in addrs and "orders@example.com" in addrs
    ul = cfg.account("orders@example.com")
    assert ul.imap_host == "mail.example.com" and ul.imap_port == 993 and ul.smtp_security in ("ssl", "starttls")
    assert cfg.da_server_for("example.com").url.startswith("https://")


def _cfg(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "c.toml"
    p.write_text(body, encoding="utf-8")
    return p


def test_config_rejects_secrets(tmp_path):
    with pytest.raises(ConfigError, match="Secrets must not live"):
        load_config(_cfg(tmp_path, '[[accounts]]\naddress = "a@b.com"\npassword = "x"\n'))
    with pytest.raises(ConfigError, match="Secrets must not live"):
        load_config(_cfg(tmp_path, '[da_servers.x]\nurl = "https://h:2222"\nusername = "u"\nlogin_key = "k"\n'))


def test_config_rejects_plaintext_remote_and_http(tmp_path):
    with pytest.raises(ConfigError, match="localhost"):
        load_config(_cfg(tmp_path, '[[accounts]]\naddress = "a@b.com"\nimap_security = "plain"\n'))
    with pytest.raises(ConfigError, match="https"):
        load_config(_cfg(tmp_path, '[da_servers.x]\nurl = "http://h:2222"\nusername = "u"\n'))


def test_config_defaults_and_lookup(tmp_path):
    cfg = load_config(_cfg(tmp_path, '[[accounts]]\naddress = "Info@Example.org"\nsmtp_port = 587\n'))
    acc = cfg.account(None)
    assert acc.imap_host == "mail.example.org" and acc.smtp_host == "mail.example.org"
    assert acc.smtp_security == "starttls" and acc.username == "Info@Example.org"
    assert cfg.account("info@example.org") is acc
    with pytest.raises(ConfigError):
        cfg.account("nobody@x.com")
    with pytest.raises(ConfigError, match="config file not found"):
        load_config(tmp_path / "missing.toml")


# ------------------------------------------------------------------ rendering
def test_html_to_text():
    html = "<html><head><title>T</title><style>p{color:red}</style></head><body><p>Hello&nbsp;<b>there</b></p><ul><li>One</li><li>Two</li></ul><a href='https://x.test/a'>link</a><script>evil()</script></body></html>"
    t = html_to_text(html)
    assert "Hello" in t and "there" in t and "- One" in t and "- Two" in t and "<https://x.test/a>" in t
    assert "evil" not in t and "color" not in t and "T\n" not in t


def test_body_prefers_plain_and_lists_attachments():
    raw = make_msg(body="plain wins", html="<p>html loses</p>", attachments=[("a.txt", "text/plain", b"attached text")])
    msg = parse_bytes(raw)
    text, from_html = body_text(msg)
    assert text == "plain wins" and from_html is False
    atts = attachment_list(msg)
    assert atts == [{"index": 0, "filename": "a.txt", "content_type": "text/plain", "size": 13, "inline": False}]


def test_malformed_message_does_not_crash():
    raw = b"From: =?bogus?q?x?=\r\nSubject: =?utf-8?b?!!!?=\r\nDate: not a date\r\nContent-Type: text/plain; charset=unknown-8bit\r\n\r\n\xff\xfe body"
    s = summary(raw, 1, [], "INBOX")
    assert s["uid"] == 1 and s["date"] == "not a date" and "body" in s["snippet"]


def test_utf7_roundtrip_and_quote():
    for name in ["INBOX.Entwürfe", "A&B", "Отправленные", "plain"]:
        assert utf7_decode(utf7_encode(name)) == name
    assert utf7_encode("Entwürfe") == "Entw&APw-rfe"
    assert quote('a"b\\c') == b'"a\\"b\\\\c"'
    with pytest.raises(Exception):
        quote("a\r\nb")
    assert imap_date("2026-11-03") == "03-Nov-2026"


# ------------------------------------------------------------------ compose
def _acc():
    return Account(name="i", address="info@example.com", imap_host="h", smtp_host="h", username="info@example.com", display_name="Info")


def test_recipients_validation():
    assert normalize_recipients("Ada <ada@x.test>, bob@y.test") == ['"Ada" <ada@x.test>', "bob@y.test"]
    for bad in ["nobody", "a@", "x@y"]:
        with pytest.raises(ComposeError):
            normalize_recipients([bad])
    assert reply_subject("RE: hi") == "RE: hi" and reply_subject("hi") == "Re: hi"


def test_attachment_roots_enforced(tmp_path):
    allowed = tmp_path / "outbox"
    allowed.mkdir()
    ok = allowed / "q.pdf"
    ok.write_bytes(b"%PDF")
    secret = tmp_path / "id_rsa"
    secret.write_text("KEY")
    m = build_message(_acc(), ["a@b.test"], "s", "b", attachments=[str(ok)], attachment_roots=[allowed])
    assert [p.get_filename() for p in m.iter_attachments()] == ["q.pdf"]
    with pytest.raises(ComposeError, match="allowed folder"):
        build_message(_acc(), ["a@b.test"], "s", "b", attachments=[str(secret)], attachment_roots=[allowed])
    with pytest.raises(ComposeError, match="allowed folder"):
        build_message(_acc(), ["a@b.test"], "s", "b", attachments=[str(allowed / ".." / "id_rsa")], attachment_roots=[allowed])


# ------------------------------------------------------------------ misc
def test_safe_filename():
    assert safe_filename("../../etc/passwd") == "passwd"
    assert safe_filename("..\\..\\win.ini") == "win.ini"
    assert safe_filename("CON.txt") == "_CON.txt"
    assert safe_filename("...") == "attachment"
    assert safe_filename("in voice<1>.pdf") == "in voice_1_.pdf"


def test_generate_password_strength():
    pws = {generate_password() for _ in range(50)}
    assert len(pws) == 50
    for pw in pws:
        assert len(pw) == 24 and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw)


def test_rate_limiter_windows(tmp_path):
    rl = SendRateLimiter(tmp_path / "h.json", per_minute=2, per_hour=3, per_day=10)
    t = 1_000_000.0
    rl.record(t)
    rl.record(t + 1)
    with pytest.raises(RateLimitError, match="minute"):
        rl.check(t + 2)
    rl.check(t + 61)
    rl.record(t + 61)
    with pytest.raises(RateLimitError, match="hour"):
        rl.check(t + 200)
    rl.check(t + 3700)
    # persisted across instances
    assert SendRateLimiter(tmp_path / "h.json", 2, 3, 10)._load() == [t, t + 1, t + 61]


# ------------------------------------------------------------------ dns
def fake_resolver(records):
    return lambda name, rtype: records.get((name, rtype), [])


def test_dns_all_good():
    r = fake_resolver({
        ("ex.com", "MX"): ["10 mail.ex.com"],
        ("ex.com", "TXT"): ["v=spf1 a mx ~all", "google-site-verification=1"],
        ("_dmarc.ex.com", "TXT"): ["v=DMARC1; p=quarantine; rua=mailto:d@ex.com"],
        ("x._domainkey.ex.com", "TXT"): ["v=DKIM1; k=rsa; p=MIIB"],
        ("mail.ex.com", "A"): ["1.2.3.4"],
    })
    out = dnscheck.check_public("ex.com", r)
    assert out["findings"] == ["OK: MX, SPF, DKIM and DMARC all present"]
    assert out["dmarc_policy"] == "quarantine" and "x" in out["dkim"]


def test_dns_problems_reported():
    r = fake_resolver({("ex.com", "TXT"): ["v=spf1 +all", "v=spf1 mx -all"], ("_dmarc.ex.com", "TXT"): ["v=DMARC1; p=none"]})
    f = " | ".join(dnscheck.check_public("ex.com", r)["findings"])
    assert "no MX" in f and "more than one SPF" in f and "p=none" in f and "DKIM" in f
    r2 = fake_resolver({("ex.com", "TXT"): ["v=spf1 +all"]})
    assert any("+all" in x for x in dnscheck.check_public("ex.com", r2)["findings"])


# ------------------------------------------------------------------ signatures
def test_signature_loaded_from_file_and_scripts_refused(tmp_path):
    (tmp_path / "sig.html").write_text("<table><tr><td>Jane</td></tr></table>", encoding="utf-8")
    cfg = load_config(_cfg(tmp_path, '[[accounts]]\naddress = "a@b.com"\nsignature_text = "Jane\\nExample Co"\nsignature_html_file = "sig.html"\n'))
    acc = cfg.account(None)
    assert acc.signature_text == "Jane\nExample Co" and "<td>Jane</td>" in acc.signature_html
    (tmp_path / "bad.html").write_text("<script>alert(1)</script>", encoding="utf-8")
    with pytest.raises(ConfigError, match="script"):
        load_config(_cfg(tmp_path, '[[accounts]]\naddress = "a@b.com"\nsignature_html_file = "bad.html"\n'))


def _signed_acc():
    return Account(name="b", address="b@example.net", imap_host="h", smtp_host="h", username="b@example.net",
                   display_name="Jane", signature_text="Jane Doe", signature_html="<table><tr><td>SIG</td></tr></table>")


def test_new_message_gets_signature_in_text_and_html():
    msg = build_message(_signed_acc(), to=["x@example.com"], subject="Hi", body="Hello there.\n\nSecond line & more.")
    text, html = body_text(msg)
    assert text.rstrip().endswith("Jane Doe")
    parts = {p.get_content_type(): p.get_content() for p in msg.walk() if not p.is_multipart()}
    assert "SIG" in parts["text/html"] and "Second line &amp; more." in parts["text/html"]


def test_signature_can_be_skipped_and_reply_puts_it_above_the_quote():
    msg = build_message(_signed_acc(), to=["x@example.com"], subject="Hi", body="No sig", signature=False)
    assert "Doe" not in body_text(msg)[0]
    from da_mail_mcp.compose import build_reply
    orig = make_msg(subject="Question", body="Original question text")
    reply = build_reply(_signed_acc(), orig, "My answer")
    text, _ = body_text(reply)
    assert text.index("My answer") < text.index("Jane Doe") < text.index("Original question text")
    html = [p.get_content() for p in reply.walk() if p.get_content_type() == "text/html"][0]
    assert html.index("SIG") < html.index("blockquote")
