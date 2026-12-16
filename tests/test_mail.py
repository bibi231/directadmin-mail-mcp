from __future__ import annotations

import pytest
from conftest import ADDRESS, PASSWORD, make_msg, utc, write_config

from da_mail_mcp.audit import RateLimitError
from da_mail_mcp.config import load_config
from da_mail_mcp.imap_client import ImapError
from da_mail_mcp.mailbox import MailError, MailService
from da_mail_mcp.render import parse_bytes


def svc(env) -> MailService:
    return MailService(load_config(env.config_path))


def seed(env):
    s = env.store
    u1 = s.add("INBOX", make_msg(subject="Order 1001", body="Please confirm order 1001"), {"\\Seen"}, utc(2026, 10, 1))
    u2 = s.add(
        "INBOX",
        make_msg(
            subject="Invoice attached", frm="Billing <billing@vendor.test>", body="See invoice",
            attachments=[("invoice.pdf", "application/pdf", b"%PDF-1.4 fake"), ("../../evil.exe", "application/octet-stream", b"MZ")],
        ),
        set(), utc(2026, 11, 1),
    )
    u3 = s.add(
        "INBOX",
        make_msg(subject="Newsletter", frm="news@shop.test", body="", html="<html><head><style>x{}</style></head><body><h1>Big Sale</h1><p>Visit <a href='https://shop.test/sale'>our shop</a></p><script>alert(1)</script></body></html>"),
        set(), utc(2026, 11, 2),
    )
    u4 = s.add("INBOX", make_msg(subject="Grüße aus München", body="Schöne Grüße"), set(), utc(2026, 11, 2))
    return u1, u2, u3, u4


def test_list_folders_special_use(mail_env):
    out = svc(mail_env).list_folders("info", with_counts=True)
    by_name = {f["name"]: f for f in out["folders"]}
    assert by_name["INBOX.Drafts"]["special_use"] == "\\Drafts"
    assert by_name["INBOX.Sent"]["special_use"] == "\\Sent"
    assert "INBOX.Entwürfe" in by_name  # modified UTF-7 decoded
    assert by_name["INBOX"]["messages"] == 0


def test_search_filters_and_order(mail_env):
    u1, u2, u3, u4 = seed(mail_env)
    s = svc(mail_env)
    out = s.search_messages(None, "inbox")
    assert [m["uid"] for m in out["messages"]] == [u4, u3, u2, u1]
    assert "untrusted" in out["notice"].lower()
    assert s.search_messages(ADDRESS, "INBOX", unread=True)["total_matches"] == 3
    assert [m["uid"] for m in s.search_messages(ADDRESS, from_="vendor.test")["messages"]] == [u2]
    assert [m["uid"] for m in s.search_messages(ADDRESS, since="2026-11-01", subject="invoice")["messages"]] == [u2]
    assert [m["uid"] for m in s.search_messages(ADDRESS, before="2026-10-02")["messages"]] == [u1]
    assert [m["uid"] for m in s.search_messages(ADDRESS, query="order 1001")["messages"]] == [u1]
    assert [m["uid"] for m in s.search_messages(ADDRESS, subject="Grüße")["messages"]] == [u4]
    assert len(s.search_messages(ADDRESS, limit=2)["messages"]) == 2
    first = s.search_messages(ADDRESS, subject="Invoice")["messages"][0]
    assert first["snippet"] == "See invoice" and first["has_attachments"] and first["unread"]
    # searching must not mark anything read
    assert "\\Seen" not in mail_env.store.folders["INBOX"].msgs[1].flags


def test_get_message_html_and_attachments(mail_env):
    _, u2, u3, _ = seed(mail_env)
    s = svc(mail_env)
    news = s.get_message(ADDRESS, u3)
    assert news["body_from_html"] is True
    assert "Big Sale" in news["body_text"] and "<https://shop.test/sale>" in news["body_text"]
    assert "alert" not in news["body_text"] and "x{}" not in news["body_text"]
    inv = s.get_message(ADDRESS, u2)
    assert [a["filename"] for a in inv["attachments"]] == ["invoice.pdf", "../../evil.exe"]
    assert inv["unread"] is True
    assert "\\Seen" not in mail_env.store.folders["INBOX"].msgs[1].flags  # PEEK only
    with pytest.raises(ImapError):
        s.get_message(ADDRESS, 999)


def test_download_attachment_sandboxed(mail_env):
    _, u2, _, _ = seed(mail_env)
    s = svc(mail_env)
    sandbox = s.config.settings.sandbox_dir.resolve()
    pdf = s.download_attachment(ADDRESS, u2, 0)
    assert pdf["size"] == len(b"%PDF-1.4 fake")
    from pathlib import Path

    p = Path(pdf["path"])
    assert sandbox in p.parents and p.read_bytes() == b"%PDF-1.4 fake"
    evil = s.download_attachment(ADDRESS, u2, 1)
    assert sandbox in Path(evil["path"]).parents
    assert ".." not in Path(evil["path"]).name and "warning" in evil
    with pytest.raises(MailError):
        s.download_attachment(ADDRESS, u2, 7)


def test_create_draft_and_reply_headers(mail_env):
    orig_raw = make_msg(
        subject="Quote request", frm="Ada <ada@client.test>", reply_to="orders@client.test",
        cc="bob@client.test, info@example.com", message_id="<orig-1@client.test>",
        references="<root-0@client.test>", body="Can you quote 500 flyers?",
    )
    uid = mail_env.store.add("INBOX", orig_raw)
    s = svc(mail_env)
    d = s.create_draft(ADDRESS, body="Sure, 50,000 naira.", reply_to_uid=uid, reply_all=True)
    assert d["folder"] == "INBOX.Drafts" and d["draft_uid"]
    stored = mail_env.store.folders["INBOX.Drafts"].msgs[-1]
    assert {"\\Draft", "\\Seen"} <= stored.flags
    m = parse_bytes(stored.raw)
    assert m["Subject"] == "Re: Quote request"
    assert m["To"] == "orders@client.test"
    assert "bob@client.test" in m["Cc"] and ADDRESS not in m["Cc"]
    assert m["In-Reply-To"] == "<orig-1@client.test>"
    assert m["References"] == "<root-0@client.test> <orig-1@client.test>"
    body = m.get_body(("plain",)).get_content()
    assert body.startswith("Sure, 50,000 naira.") and "> Can you quote 500 flyers?" in body
    assert m["From"] == "Example Info <info@example.com>"

    plain = s.create_draft(ADDRESS, to=["x@y.test"], subject="New", body="Hi")
    assert plain["subject"] == "New" and plain["in_reply_to"] == ""
    with pytest.raises(MailError):
        s.create_draft(ADDRESS, to=["not-an-address"], subject="x", body="y")
    with pytest.raises(MailError):
        s.create_draft(ADDRESS, to=["x@y.test"], subject="a\r\nBcc: victim@z.test", body="y")


def test_send_requires_confirm_then_sends_draft(mail_env):
    s = svc(mail_env)
    d = s.create_draft(ADDRESS, to=["Ada <ada@client.test>"], bcc=["boss@example.com"], subject="Hello", body="Body here")
    preview = s.send_message(ADDRESS, draft_uid=d["draft_uid"])
    assert preview["sent"] is False and preview["requires_confirmation"] is True
    assert preview["preview"]["recipient_count"] == 2
    assert mail_env.smtp.messages == []
    assert s.send_message(ADDRESS, draft_uid=d["draft_uid"], confirm="true")["sent"] is False  # only real True counts

    res = s.send_message(ADDRESS, draft_uid=d["draft_uid"], confirm=True)
    assert res["sent"] is True and res["saved_to"] == "INBOX.Sent"
    assert len(mail_env.smtp.messages) == 1
    got = mail_env.smtp.messages[0]
    assert got["from"] == ADDRESS and sorted(got["rcpts"]) == ["ada@client.test", "boss@example.com"]
    assert b"boss@example.com" not in got["data"]  # Bcc stripped from the transmitted copy
    assert mail_env.store.folders["INBOX.Drafts"].msgs == []  # draft removed
    sent = mail_env.store.folders["INBOX.Sent"].msgs
    assert len(sent) == 1 and "\\Seen" in sent[0].flags


def test_direct_send_disabled_by_default(mail_env):
    s = svc(mail_env)
    with pytest.raises(MailError, match="direct sending is disabled"):
        s.send_message(ADDRESS, confirm=True, to=["a@b.test"], subject="x", body="y")
    assert mail_env.smtp.messages == []


def test_direct_send_when_enabled_and_rate_limit(mail_env):
    write_config(mail_env.config_path, mail_env.imap.port, mail_env.smtp_port, mail_env.tmp / "state",
                 extra_settings="allow_direct_send = true\nsend_per_hour = 1")
    s = svc(mail_env)
    r = s.send_message(ADDRESS, confirm=True, to=["a@b.test"], subject="x", body="y")
    assert r["sent"] is True and len(mail_env.smtp.messages) == 1
    with pytest.raises(RateLimitError):
        s.send_message(ADDRESS, confirm=True, to=["a@b.test"], subject="x", body="y")
    assert len(mail_env.smtp.messages) == 1


def test_send_refuses_foreign_from_and_too_many_recipients(mail_env):
    raw = make_msg(frm="ceo@other.test", to="a@b.test", subject="spoof")
    uid = mail_env.store.add("INBOX.Drafts", raw, {"\\Draft"})
    s = svc(mail_env)
    with pytest.raises(MailError, match="refusing"):
        s.send_message(ADDRESS, draft_uid=uid, confirm=True)
    many = [f"u{i}@b.test" for i in range(30)]
    d = s.create_draft(ADDRESS, to=many, subject="x", body="y")
    with pytest.raises(MailError, match="exceeds"):
        s.send_message(ADDRESS, draft_uid=d["draft_uid"], confirm=True)
    assert mail_env.smtp.messages == []


def test_flags_and_move(mail_env):
    u1, u2, _, _ = seed(mail_env)
    s = svc(mail_env)
    s.set_flags(ADDRESS, "INBOX", [u2], "\\Seen", True, "mark_read")
    inbox = {m.uid: m for m in mail_env.store.folders["INBOX"].msgs}
    assert "\\Seen" in inbox[u2].flags
    s.set_flags(ADDRESS, "INBOX", [u1], "\\Seen", False, "mark_unread")
    assert "\\Seen" not in inbox[u1].flags
    s.set_flags(ADDRESS, "INBOX", [u1, u2], "\\Flagged", True, "flag")
    assert all("\\Flagged" in inbox[u].flags for u in (u1, u2))
    r = s.move_message(ADDRESS, [u1], "archive")
    assert r["to"] == "INBOX.Archive"
    # MOVE is only advertised after login (Dovecot behaviour); it must still be used
    assert any(" UID MOVE " in line for line in mail_env.imap.log)
    assert not any("EXPUNGE" in line for line in mail_env.imap.log)
    assert u1 not in {m.uid for m in mail_env.store.folders["INBOX"].msgs}
    assert len(mail_env.store.folders["INBOX.Archive"].msgs) == 1


def test_move_without_move_capability_uses_copy_expunge(mail_env):
    mail_env.imap.capabilities.remove("MOVE")
    u1, u2, _, _ = seed(mail_env)
    mail_env.store.folders["INBOX"].msgs[0].flags.add("\\Deleted")  # someone else's pending delete
    svc(mail_env).move_message(ADDRESS, [u2], "trash")
    uids = {m.uid for m in mail_env.store.folders["INBOX"].msgs}
    assert u2 not in uids and u1 in uids  # UID EXPUNGE only removed the moved message
    assert any(" UID EXPUNGE " in line for line in mail_env.imap.log)


def test_no_uidplus_never_expunges_other_deleted_messages(mail_env):
    mail_env.imap.capabilities.remove("MOVE")
    mail_env.imap.capabilities.remove("UIDPLUS")
    u1, u2, _, _ = seed(mail_env)
    mail_env.store.folders["INBOX"].msgs[0].flags.add("\\Deleted")
    svc(mail_env).move_message(ADDRESS, [u2], "trash")
    inbox = {m.uid: m for m in mail_env.store.folders["INBOX"].msgs}
    assert u1 in inbox  # the other \Deleted message survived
    assert "\\Deleted" in inbox[u2].flags  # ours is only flagged
    assert not any(line.split(" ", 1)[1].startswith("EXPUNGE") for line in mail_env.imap.log)
    assert len(mail_env.store.folders["INBOX.Trash"].msgs) == 1


def test_get_thread_across_inbox_and_sent(mail_env):
    st = mail_env.store
    a = st.add("INBOX", make_msg(subject="Flyers", message_id="<t1@client.test>", date="Mon, 02 Nov 2026 09:00:00 +0000", body="first"))
    st.add("INBOX.Sent", make_msg(subject="Re: Flyers", frm=ADDRESS, to="ada@client.test", message_id="<t2@example.com>",
                                  in_reply_to="<t1@client.test>", references="<t1@client.test>", date="Mon, 02 Nov 2026 10:00:00 +0000", body="second"))
    st.add("INBOX", make_msg(subject="Re: Flyers", message_id="<t3@client.test>", in_reply_to="<t2@example.com>",
                             references="<t1@client.test> <t2@example.com>", date="Mon, 02 Nov 2026 11:00:00 +0000", body="third"))
    st.add("INBOX", make_msg(subject="Unrelated", message_id="<zz@client.test>", body="nope"))
    s = svc(mail_env)
    t = s.get_thread(ADDRESS, uid=a)
    assert [m["body_text"] for m in t["messages"]] == ["first", "second", "third"]
    t2 = s.get_thread(ADDRESS, message_id="<t3@client.test>")
    assert t2["count"] == 3


def test_login_failure_does_not_leak_password(mail_env, memory_keyring):
    memory_keyring.set_password("da-mail-mcp", ADDRESS, "wrong-password-xyz")
    with pytest.raises(ImapError) as ei:
        svc(mail_env).list_folders(ADDRESS)
    assert "wrong-password-xyz" not in str(ei.value)
    assert all("wrong-password-xyz" not in line for line in mail_env.imap.log)


def test_audit_log_has_actions_not_content(mail_env):
    seed(mail_env)
    s = svc(mail_env)
    s.search_messages(ADDRESS)
    d = s.create_draft(ADDRESS, to=["a@b.test"], subject="Secret subject 42", body="Secret body 42")
    s.send_message(ADDRESS, draft_uid=d["draft_uid"], confirm=True)
    log = s.config.settings.audit_log.read_text(encoding="utf-8")
    assert '"action": "send_message"' in log and '"action": "create_draft"' in log
    assert "Secret subject 42" not in log and "Secret body 42" not in log and PASSWORD not in log
