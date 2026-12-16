from __future__ import annotations

import base64
from urllib.parse import parse_qs, urlencode

import httpx
import pytest

from da_mail_mcp.admin import AdminService
from da_mail_mcp.config import ConfigError, load_config
from da_mail_mcp.directadmin import DAError, DirectAdminClient

LOGIN_KEY = "LK-test-0123456789"


class FakeDA:
    """Records requests and answers like DirectAdmin's legacy API."""

    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.mailboxes = {"info": "quota=1024&usage=12.5&limit=200&sent=3&suspended=no"}
        self.forwarders = {"sales": "a@x.test,b@x.test"}
        self.autoresponders: dict[str, str] = {}
        self.fail_next: str | None = None
        self.html = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.html:
            return httpx.Response(200, text="<html><body>Please login</body></html>", headers={"content-type": "text/html"})
        if self.fail_next:
            msg, self.fail_next = self.fail_next, None
            return httpx.Response(200, text=urlencode({"error": "1", "text": msg, "details": "from fake"}))
        cmd = request.url.path.strip("/")
        q = dict(request.url.params)
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()} if request.method == "POST" else {}
        action = form.get("action") or q.get("action")
        if cmd == "CMD_API_LOGIN_TEST":
            return httpx.Response(200, text="error=0&text=Login OK")
        if cmd == "CMD_API_SHOW_DOMAINS":
            return httpx.Response(200, text="list[]=example.com&list[]=other.com")
        if cmd == "CMD_API_POP":
            if action == "full_list":
                return httpx.Response(200, text=urlencode(self.mailboxes))
            if action == "list":
                return httpx.Response(200, text="&".join(f"list[]={u}" for u in self.mailboxes))
            if action == "create":
                self.mailboxes[form["user"]] = f"quota={form['quota']}&usage=0"
                return httpx.Response(200, text="error=0&text=Created")
            if action == "modify":
                return httpx.Response(200, text="error=0&text=Modified")
            if action == "delete":
                self.mailboxes.pop(form["user"], None)
                return httpx.Response(200, text="error=0&text=Deleted")
        if cmd == "CMD_API_EMAIL_FORWARDERS":
            if request.method == "GET":
                return httpx.Response(200, text=urlencode(self.forwarders))
            if action == "create":
                self.forwarders[form["user"]] = form["email"]
            elif action == "delete":
                self.forwarders.pop(form["select0"], None)
            return httpx.Response(200, text="error=0&text=ok")
        if cmd == "CMD_API_EMAIL_AUTORESPONDER":
            if request.method == "GET":
                return httpx.Response(200, text=urlencode({k: "" for k in self.autoresponders}))
            if action in ("create", "modify"):
                self.autoresponders[form["user"]] = form["text"]
            elif action == "delete":
                self.autoresponders.pop(form["select0"], None)
            return httpx.Response(200, text="error=0&text=ok")
        if cmd == "CMD_API_DNS_CONTROL":
            return httpx.Response(200, text=(
                "example.com.\t14400\tIN\tMX\t10 mail\n"
                'example.com.\t14400\tIN\tTXT\t"v=spf1 a mx ip4:1.2.3.4 ~all"\n'
                'x._domainkey\t14400\tIN\tTXT\t"v=DKIM1; k=rsa; p=MIIBIjAN"\n'
            ))
        return httpx.Response(404)

    def posts(self):
        return [{k: v[0] for k, v in parse_qs(r.content.decode()).items()} for r in self.requests if r.method == "POST"]


CONFIG = """
[settings]
state_dir = '{state}'

[da_servers.da1]
url = "https://da1.example.net:2222"
username = "exampleuser"
domains = ["example.com"]
"""


@pytest.fixture
def da(tmp_path, memory_keyring):
    p = tmp_path / "da-mail.toml"
    p.write_text(CONFIG.format(state=(tmp_path / "state").as_posix()), encoding="utf-8")
    memory_keyring.set_password("da-mail-mcp:directadmin", "da1", LOGIN_KEY)
    fake = FakeDA()
    cfg = load_config(p)
    factory = lambda srv: DirectAdminClient(srv, transport=httpx.MockTransport(fake))  # noqa: E731
    svc = AdminService(cfg, client_factory=factory, resolver=lambda n, t: [])
    return svc, fake, memory_keyring, cfg


def test_basic_auth_uses_login_key(da):
    svc, fake, _, _ = da
    svc.list_mailboxes("example.com")
    auth = fake.requests[0].headers["authorization"]
    assert auth == "Basic " + base64.b64encode(f"exampleuser:{LOGIN_KEY}".encode()).decode()
    assert fake.requests[0].url.host == "da1.example.net" and fake.requests[0].url.port == 2222


def test_list_mailboxes_full_list(da):
    svc, _, _, _ = da
    out = svc.list_mailboxes("example.com")
    assert out["mailboxes"] == [{
        "user": "info", "address": "info@example.com", "quota_mb": "1024", "usage_mb": "12.5",
        "send_limit": "200", "sent_today": "3", "suspended": "no",
    }]


def test_list_domains_filtered(da):
    svc, _, _, _ = da
    assert svc.list_domains()["domains"] == ["example.com"]


def test_domain_scope_enforced(da):
    svc, fake, _, _ = da
    with pytest.raises(ConfigError):
        svc.list_mailboxes("notmine.com")
    assert fake.requests == []


def test_create_mailbox_password_only_in_keyring(da):
    svc, fake, kr, cfg = da
    out = svc.create_mailbox("example.com", "orders", quota_mb=500)
    stored = kr.get_password("da-mail-mcp", "orders@example.com")
    assert stored and len(stored) >= 24
    post = fake.posts()[-1]
    assert post["action"] == "create" and post["passwd"] == stored == post["passwd2"] and post["quota"] == "500"
    assert stored not in repr(out)
    assert stored not in cfg.settings.audit_log.read_text(encoding="utf-8")
    assert out["created"] is True and "keyring" in out["password"]


def test_create_existing_mailbox_rejected(da):
    svc, fake, kr, _ = da
    with pytest.raises(DAError, match="already exists"):
        svc.create_mailbox("example.com", "info")
    assert kr.get_password("da-mail-mcp", "info@example.com") is None


def test_create_failure_rolls_back_keyring(da):
    svc, fake, kr, _ = da
    real = fake.__call__

    def failing(req):
        if req.method == "POST":
            fake.fail_next = "Password too weak"
        return real(req)

    svc.client_factory = lambda srv: DirectAdminClient(srv, transport=httpx.MockTransport(failing))
    with pytest.raises(DAError, match="Password too weak"):
        svc.create_mailbox("example.com", "new")
    assert kr.get_password("da-mail-mcp", "new@example.com") is None


def test_set_password_rotates_and_restores_on_failure(da):
    svc, fake, kr, _ = da
    kr.set_password("da-mail-mcp", "info@example.com", "old-pw")
    out = svc.set_mailbox_password("example.com", "info")
    new = kr.get_password("da-mail-mcp", "info@example.com")
    assert new != "old-pw" and fake.posts()[-1]["passwd"] == new and new not in repr(out)
    real = fake.__call__

    def failing(req):
        if req.method == "POST":
            fake.fail_next = "nope"
        return real(req)

    svc.client_factory = lambda srv: DirectAdminClient(srv, transport=httpx.MockTransport(failing))
    with pytest.raises(DAError):
        svc.set_mailbox_password("example.com", "info")
    assert kr.get_password("da-mail-mcp", "info@example.com") == new
    with pytest.raises(DAError, match="does not exist"):
        svc.set_mailbox_password("example.com", "ghost")


def test_delete_requires_confirm(da):
    svc, fake, kr, _ = da
    r = svc.delete_mailbox("example.com", "info")
    assert r["requires_confirmation"] and fake.requests == []
    r = svc.delete_forwarder("example.com", "sales", confirm=False)
    assert r["requires_confirmation"] and fake.requests == []
    kr.set_password("da-mail-mcp", "info@example.com", "pw")
    assert svc.delete_mailbox("example.com", "info", confirm=True)["done"] is True
    assert fake.posts()[-1] == {"action": "delete", "domain": "example.com", "user": "info"}
    assert kr.get_password("da-mail-mcp", "info@example.com") is None


def test_forwarders(da):
    svc, fake, _, _ = da
    out = svc.list_forwarders("example.com")
    assert out["forwarders"] == [{"user": "sales", "address": "sales@example.com", "destinations": ["a@x.test", "b@x.test"]}]
    svc.add_forwarder("example.com", "hello", ["me@x.test", "you@x.test"])
    assert fake.posts()[-1] == {"action": "create", "domain": "example.com", "user": "hello", "email": "me@x.test,you@x.test"}
    with pytest.raises(DAError):
        svc.add_forwarder("example.com", "bad", ["not an email"])
    svc.delete_forwarder("example.com", "hello", confirm=True)
    assert fake.posts()[-1] == {"action": "delete", "domain": "example.com", "select0": "hello"}


def test_autoresponder_create_then_modify(da):
    svc, fake, _, _ = da
    assert svc.set_autoresponder("example.com", "info", "Out of office", reply_once_time="1d")["mode"] == "created"
    assert fake.posts()[-1]["action"] == "create" and fake.posts()[-1]["cc"] == "OFF"
    assert svc.set_autoresponder("example.com", "info", "Back Monday", cc_to="me@x.test")["mode"] == "updated"
    last = fake.posts()[-1]
    assert last["action"] == "modify" and last["cc"] == "ON" and last["email"] == "me@x.test"
    assert svc.list_autoresponders("example.com")["autoresponders"] == ["info@example.com"]
    with pytest.raises(DAError):
        svc.set_autoresponder("example.com", "info", "x", reply_once_time="3 weeks")


def test_errors_and_html_login_page(da):
    svc, fake, _, _ = da
    fake.fail_next = "Domain does not exist"
    with pytest.raises(DAError, match="Domain does not exist"):
        svc.list_forwarders("example.com")
    fake.html = True
    with pytest.raises(DAError, match="Login Key"):
        svc.list_forwarders("example.com")


def test_command_whitelist_and_input_validation(da):
    _, fake, _, cfg = da
    c = DirectAdminClient(cfg.da_servers["da1"], login_key="k", transport=httpx.MockTransport(fake))
    with pytest.raises(DAError, match="not permitted"):
        c.call("CMD_API_DNS_CONTROL", "POST", data={"action": "add"})
    with pytest.raises(DAError, match="not permitted"):
        c.call("CMD_API_ACCOUNT_USER", "POST")
    with pytest.raises(DAError):
        c.create_mailbox("example.com", "bad user", "x", 1)
    with pytest.raises(DAError):
        c.create_mailbox("example.com", "info@example.com", "x", 1)
    with pytest.raises(DAError):
        c.list_mailboxes("exa mple.com")
    assert fake.requests == []


def test_dns_zone_read_only(da):
    svc, fake, _, _ = da
    out = svc.check_mail_dns("example.com")
    zone = out["directadmin_zone"]["records_present"]
    assert zone == {"mx": True, "spf": True, "dkim": True, "dmarc": False}
    assert all(r.method == "GET" for r in fake.requests)
    assert any("public DNS" in f for f in out["findings"])  # zone has records the (empty) public DNS lacks
