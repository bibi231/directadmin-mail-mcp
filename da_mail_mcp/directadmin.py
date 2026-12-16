"""DirectAdmin legacy HTTP API client restricted to e-mail commands.

Auth is HTTP Basic with the DA username and a Login Key (not the account
password). Only the commands in ALLOWED_COMMANDS can be called, and
CMD_API_DNS_CONTROL is only ever read with GET.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs

import httpx

from .config import DAServer
from .credentials import get_da_login_key

ALLOWED_COMMANDS = {
    "CMD_API_POP": {"GET", "POST"},
    "CMD_API_EMAIL_FORWARDERS": {"GET", "POST"},
    "CMD_API_EMAIL_AUTORESPONDER": {"GET", "POST"},
    "CMD_API_EMAIL_AUTORESPONDER_MODIFY": {"GET"},
    "CMD_API_DNS_CONTROL": {"GET"},
    "CMD_API_SHOW_DOMAINS": {"GET"},
    "CMD_API_LOGIN_TEST": {"GET"},
}

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
_USER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_REPLY_ONCE = {"1m", "10m", "30m", "1h", "2h", "6h", "12h", "1d", "2d", "3d", "4d", "5d", "6d", "7d", "14d"}


class DAError(Exception):
    pass


def check_domain(domain: str) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(d):
        raise DAError(f"invalid domain {domain!r}")
    return d


def check_user(user: str) -> str:
    u = (user or "").strip().lower()
    if "@" in u:
        raise DAError("pass only the part before @ as user")
    if not _USER_RE.match(u):
        raise DAError(f"invalid mailbox user {user!r} (letters, digits, . _ - only)")
    return u


def parse_response(text: str) -> dict[str, list[str]]:
    return parse_qs(text.strip(), keep_blank_values=True)


def _first(d: dict[str, list[str]], k: str, default: str = "") -> str:
    v = d.get(k)
    return v[0] if v else default


class DirectAdminClient:
    def __init__(self, srv: DAServer, login_key: str | None = None, transport: httpx.BaseTransport | None = None):
        self.srv = srv
        key = login_key if login_key is not None else get_da_login_key(srv)
        self._http = httpx.Client(
            base_url=srv.url,
            auth=httpx.BasicAuth(srv.username, key),
            timeout=srv.timeout,
            verify=srv.verify_tls,
            follow_redirects=False,
            transport=transport,
            headers={"User-Agent": "da-mail-mcp/0.1"},
        )

    def close(self) -> None:
        self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def call(self, cmd: str, method: str = "GET", params: dict | None = None, data: dict | None = None) -> dict[str, list[str]]:
        allowed = ALLOWED_COMMANDS.get(cmd)
        if not allowed or method not in allowed:
            raise DAError(f"{method} {cmd} is not permitted by this tool")
        try:
            resp = self._http.request(method, f"/{cmd}", params=params, data=data)
        except httpx.HTTPError as exc:
            raise DAError(f"DirectAdmin request to {self.srv.name} failed: {type(exc).__name__}") from None
        if resp.status_code in (401, 403):
            raise DAError(f"DirectAdmin {self.srv.name} rejected the Login Key ({resp.status_code}); check key, allowed commands and IP list")
        if resp.status_code >= 300:
            raise DAError(f"DirectAdmin {self.srv.name} returned HTTP {resp.status_code} for {cmd}")
        body = resp.text
        ctype = resp.headers.get("content-type", "")
        if body.lstrip().startswith("<") or "text/html" in ctype and "=" not in body[:200]:
            raise DAError(
                f"DirectAdmin {self.srv.name} returned an HTML page for {cmd}: the Login Key is wrong, expired, "
                "IP-restricted, or not allowed to run this command"
            )
        if cmd == "CMD_API_DNS_CONTROL" and "error=" not in body[:50]:
            return {"_raw": [body]}
        parsed = parse_response(body)
        if _first(parsed, "error", "0") not in ("0", ""):
            text = _first(parsed, "text") or "error"
            details = _first(parsed, "details")
            raise DAError(f"DirectAdmin: {text}" + (f" ({details})" if details else ""))
        return parsed

    # ---------------------------------------------------------------- domains
    def login_test(self) -> bool:
        self.call("CMD_API_LOGIN_TEST")
        return True

    def list_domains(self) -> list[str]:
        r = self.call("CMD_API_SHOW_DOMAINS")
        return sorted(set(r.get("list[]", [])))

    # ---------------------------------------------------------------- mailboxes
    def list_mailboxes(self, domain: str) -> list[dict]:
        domain = check_domain(domain)
        try:
            r = self.call("CMD_API_POP", params={"action": "full_list", "domain": domain})
            out = []
            for user, vals in r.items():
                if user in ("error", "text", "details") or user.endswith("[]"):
                    continue
                info = parse_qs(vals[0]) if vals and "=" in vals[0] else {}
                out.append(
                    {
                        "user": user,
                        "address": f"{user}@{domain}",
                        "quota_mb": _first(info, "quota") or None,
                        "usage_mb": _first(info, "usage") or None,
                        "send_limit": _first(info, "limit") or None,
                        "sent_today": _first(info, "sent") or None,
                        "suspended": _first(info, "suspended") or None,
                    }
                )
            if out:
                return sorted(out, key=lambda x: x["user"])
        except DAError:
            pass
        r = self.call("CMD_API_POP", params={"action": "list", "domain": domain})
        return [{"user": u, "address": f"{u}@{domain}"} for u in sorted(r.get("list[]", []))]

    def create_mailbox(self, domain: str, user: str, password: str, quota_mb: int, send_limit: int | None = None) -> None:
        data = {
            "action": "create",
            "domain": check_domain(domain),
            "user": check_user(user),
            "passwd": password,
            "passwd2": password,
            "quota": str(int(quota_mb)),
        }
        if send_limit is not None:
            data["limit"] = str(int(send_limit))
        self.call("CMD_API_POP", "POST", data=data)

    def set_mailbox_password(self, domain: str, user: str, password: str, quota_mb: int | None = None) -> None:
        data = {
            "action": "modify",
            "domain": check_domain(domain),
            "user": check_user(user),
            "passwd": password,
            "passwd2": password,
        }
        if quota_mb is not None:
            data["quota"] = str(int(quota_mb))
        self.call("CMD_API_POP", "POST", data=data)

    def delete_mailbox(self, domain: str, user: str) -> None:
        self.call("CMD_API_POP", "POST", data={"action": "delete", "domain": check_domain(domain), "user": check_user(user)})

    # ---------------------------------------------------------------- forwarders
    def list_forwarders(self, domain: str) -> dict[str, list[str]]:
        r = self.call("CMD_API_EMAIL_FORWARDERS", params={"domain": check_domain(domain)})
        return {k: [x.strip() for x in v[0].split(",") if x.strip()] for k, v in r.items() if k not in ("error", "text", "details")}

    def add_forwarder(self, domain: str, user: str, destinations: list[str]) -> None:
        dests = [d.strip() for d in destinations if d.strip()]
        if not dests:
            raise DAError("at least one destination address is required")
        for d in dests:
            if not re.match(r"^[^@\s,]+@[^@\s,]+\.[^@\s,]+$", d):
                raise DAError(f"invalid destination {d!r}")
        self.call(
            "CMD_API_EMAIL_FORWARDERS",
            "POST",
            data={"action": "create", "domain": check_domain(domain), "user": check_user(user), "email": ",".join(dests)},
        )

    def delete_forwarder(self, domain: str, user: str) -> None:
        self.call("CMD_API_EMAIL_FORWARDERS", "POST", data={"action": "delete", "domain": check_domain(domain), "select0": check_user(user)})

    # ---------------------------------------------------------------- autoresponders
    def list_autoresponders(self, domain: str) -> list[str]:
        r = self.call("CMD_API_EMAIL_AUTORESPONDER", params={"domain": check_domain(domain)})
        return sorted(k for k in r if k not in ("error", "text", "details"))

    def set_autoresponder(
        self,
        domain: str,
        user: str,
        text: str,
        subject: str | None = None,
        cc_to: str | None = None,
        reply_once_time: str | None = None,
    ) -> str:
        domain, user = check_domain(domain), check_user(user)
        if not text or not text.strip():
            raise DAError("autoresponder text is required")
        exists = user in self.list_autoresponders(domain)
        data = {
            "action": "modify" if exists else "create",
            "domain": domain,
            "user": user,
            "text": text,
            "cc": "ON" if cc_to else "OFF",
        }
        if cc_to:
            data["email"] = cc_to
        if subject:
            data["subject"] = subject
        if reply_once_time:
            if reply_once_time not in _REPLY_ONCE:
                raise DAError(f"reply_once_time must be one of {sorted(_REPLY_ONCE)}")
            data["reply_once_time"] = reply_once_time
        self.call("CMD_API_EMAIL_AUTORESPONDER", "POST", data=data)
        return data["action"]

    def delete_autoresponder(self, domain: str, user: str) -> None:
        self.call("CMD_API_EMAIL_AUTORESPONDER", "POST", data={"action": "delete", "domain": check_domain(domain), "select0": check_user(user)})

    # ---------------------------------------------------------------- dns (read only)
    def dns_zone(self, domain: str) -> str:
        r = self.call("CMD_API_DNS_CONTROL", params={"domain": check_domain(domain)})
        return r.get("_raw", [""])[0]
