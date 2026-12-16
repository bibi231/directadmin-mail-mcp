"""DirectAdmin mailbox administration. Generated passwords go straight to the
keyring and are never returned, logged or printed."""

from __future__ import annotations

from typing import Callable

from . import credentials, dnscheck
from .audit import AuditLog
from .config import Config, ConfigError, DAServer
from .directadmin import DAError, DirectAdminClient, check_domain, check_user

ClientFactory = Callable[[DAServer], DirectAdminClient]

_STORED = "Stored in the OS keyring (Windows Credential Manager), service 'da-mail-mcp', user '{addr}'. Not shown."


class AdminService:
    def __init__(self, config: Config, client_factory: ClientFactory | None = None, resolver=None):
        self.config = config
        self.audit = AuditLog(config.settings.audit_log)
        self.client_factory = client_factory or (lambda srv: DirectAdminClient(srv))
        self.resolver = resolver or dnscheck.public_resolver

    def _client(self, domain: str | None, server: str | None) -> tuple[DAServer, DirectAdminClient]:
        if domain:
            srv = self.config.da_server_for(check_domain(domain), server)
        elif server:
            if server not in self.config.da_servers:
                raise ConfigError(f"unknown DirectAdmin server {server!r}")
            srv = self.config.da_servers[server]
        elif len(self.config.da_servers) == 1:
            srv = next(iter(self.config.da_servers.values()))
        else:
            raise ConfigError("pass server= (several DirectAdmin servers configured)")
        return srv, self.client_factory(srv)

    @staticmethod
    def _confirm_needed(what: str, warning: str) -> dict:
        return {"done": False, "requires_confirmation": True, "action": what, "warning": warning,
                "next_step": "Ask the user. Only if they explicitly approve, call again with confirm=true."}

    # ------------------------------------------------------------------ domains
    def list_domains(self, server: str | None = None) -> dict:
        srv, c = self._client(None, server)
        with c:
            domains = c.list_domains()
        if srv.domains:
            domains = [d for d in domains if d in srv.domains]
        self.audit.write("da_list_domains", server=srv.name, count=len(domains))
        return {"server": srv.name, "domains": domains}

    # ------------------------------------------------------------------ mailboxes
    def list_mailboxes(self, domain: str, server: str | None = None) -> dict:
        srv, c = self._client(domain, server)
        with c:
            boxes = c.list_mailboxes(domain)
        self.audit.write("da_list_mailboxes", server=srv.name, domain=domain, count=len(boxes))
        return {"server": srv.name, "domain": check_domain(domain), "mailboxes": boxes}

    def create_mailbox(self, domain: str, user: str, quota_mb: int = 1024, send_limit: int | None = None, server: str | None = None) -> dict:
        domain, user = check_domain(domain), check_user(user)
        if quota_mb < 0:
            raise DAError("quota_mb must be >= 0 (0 = unlimited)")
        srv, c = self._client(domain, server)
        address = f"{user}@{domain}"
        with c:
            existing = {b["user"] for b in c.list_mailboxes(domain)}
            if user in existing:
                raise DAError(f"{address} already exists; use da_set_mailbox_password to reset it")
            self._with_new_password(address, lambda pw: c.create_mailbox(domain, user, pw, quota_mb, send_limit))
        self.audit.write("da_create_mailbox", server=srv.name, address=address, quota_mb=quota_mb)
        return {
            "created": True,
            "address": address,
            "quota_mb": quota_mb,
            "password": _STORED.format(addr=address),
            "next_step": (
                f"To read/send from it here, add an [[accounts]] block with address = \"{address}\" to the config "
                f"(or run: damail.py add-account --address {address} --skip-password)."
            ),
        }

    def set_mailbox_password(self, domain: str, user: str, server: str | None = None) -> dict:
        domain, user = check_domain(domain), check_user(user)
        srv, c = self._client(domain, server)
        address = f"{user}@{domain}"
        with c:
            existing = {b["user"] for b in c.list_mailboxes(domain)}
            if user not in existing:
                raise DAError(f"{address} does not exist on {srv.name}")
            self._with_new_password(address, lambda pw: c.set_mailbox_password(domain, user, pw))
        self.audit.write("da_set_mailbox_password", server=srv.name, address=address)
        return {"changed": True, "address": address, "password": _STORED.format(addr=address),
                "note": "Mail clients using the old password (phones, Outlook) must be updated."}

    @staticmethod
    def _with_new_password(address: str, action) -> None:
        """Store a fresh password first, run the DA call, roll the keyring back on failure."""
        previous = credentials.get_mailbox_password(address)
        pw = credentials.generate_password()
        credentials.set_mailbox_password(address, pw)
        try:
            action(pw)
        except Exception:
            if previous is not None:
                credentials.set_mailbox_password(address, previous)
            else:
                credentials.delete_mailbox_password(address)
            raise
        finally:
            del pw

    def delete_mailbox(self, domain: str, user: str, confirm: bool = False, server: str | None = None) -> dict:
        domain, user = check_domain(domain), check_user(user)
        address = f"{user}@{domain}"
        if confirm is not True:
            return self._confirm_needed(f"delete mailbox {address}", "Permanently deletes the mailbox and ALL mail in it. Cannot be undone.")
        srv, c = self._client(domain, server)
        with c:
            c.delete_mailbox(domain, user)
        credentials.delete_mailbox_password(address)
        self.audit.write("da_delete_mailbox", server=srv.name, address=address)
        return {"done": True, "deleted": address}

    # ------------------------------------------------------------------ forwarders
    def list_forwarders(self, domain: str, server: str | None = None) -> dict:
        srv, c = self._client(domain, server)
        with c:
            fw = c.list_forwarders(domain)
        self.audit.write("da_list_forwarders", server=srv.name, domain=domain, count=len(fw))
        return {"server": srv.name, "domain": check_domain(domain), "forwarders": [{"user": k, "address": f"{k}@{domain}", "destinations": v} for k, v in sorted(fw.items())]}

    def add_forwarder(self, domain: str, user: str, destinations: list[str], server: str | None = None) -> dict:
        srv, c = self._client(domain, server)
        with c:
            c.add_forwarder(domain, user, destinations)
        self.audit.write("da_add_forwarder", server=srv.name, address=f"{user}@{domain}", destinations=destinations)
        return {"created": True, "address": f"{check_user(user)}@{check_domain(domain)}", "destinations": destinations}

    def delete_forwarder(self, domain: str, user: str, confirm: bool = False, server: str | None = None) -> dict:
        address = f"{check_user(user)}@{check_domain(domain)}"
        if confirm is not True:
            return self._confirm_needed(f"delete forwarder {address}", "Mail to this address will stop being forwarded.")
        srv, c = self._client(domain, server)
        with c:
            c.delete_forwarder(domain, user)
        self.audit.write("da_delete_forwarder", server=srv.name, address=address)
        return {"done": True, "deleted": address}

    # ------------------------------------------------------------------ autoresponders
    def list_autoresponders(self, domain: str, server: str | None = None) -> dict:
        srv, c = self._client(domain, server)
        with c:
            users = c.list_autoresponders(domain)
        return {"server": srv.name, "domain": check_domain(domain), "autoresponders": [f"{u}@{domain}" for u in users]}

    def set_autoresponder(self, domain: str, user: str, text: str, subject: str | None = None,
                          cc_to: str | None = None, reply_once_time: str | None = None, server: str | None = None) -> dict:
        srv, c = self._client(domain, server)
        with c:
            action = c.set_autoresponder(domain, user, text, subject, cc_to, reply_once_time)
        self.audit.write("da_set_autoresponder", server=srv.name, address=f"{user}@{domain}", mode=action)
        return {"ok": True, "address": f"{check_user(user)}@{check_domain(domain)}", "mode": "updated" if action == "modify" else "created"}

    def delete_autoresponder(self, domain: str, user: str, confirm: bool = False, server: str | None = None) -> dict:
        address = f"{check_user(user)}@{check_domain(domain)}"
        if confirm is not True:
            return self._confirm_needed(f"delete autoresponder {address}", "The automatic reply will be removed.")
        srv, c = self._client(domain, server)
        with c:
            c.delete_autoresponder(domain, user)
        self.audit.write("da_delete_autoresponder", server=srv.name, address=address)
        return {"done": True, "deleted": address}

    # ------------------------------------------------------------------ dns
    def check_mail_dns(self, domain: str, include_da_zone: bool = True, dkim_selectors: list[str] | None = None, server: str | None = None) -> dict:
        domain = check_domain(domain)
        result = dnscheck.check_public(domain, self.resolver, dkim_selectors)
        da = None
        if include_da_zone and self.config.da_servers:
            try:
                srv, c = self._client(domain, server)
                with c:
                    da = dnscheck.check_da_zone(c.dns_zone(domain), domain)
                da["server"] = srv.name
            except (DAError, ConfigError, credentials.SecretError) as exc:
                da = {"error": str(exc)}
        if da and "records_present" in da:
            result["findings"] += dnscheck.compare(result, da)
        result["directadmin_zone"] = da
        self.audit.write("da_check_mail_dns", domain=domain)
        return result
