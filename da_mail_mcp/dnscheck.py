"""Public-DNS (and optionally DirectAdmin-zone) check of MX, SPF, DKIM and DMARC."""

from __future__ import annotations

import re
from typing import Callable

import dns.exception
import dns.resolver

DEFAULT_DKIM_SELECTORS = ["x", "default", "dkim", "mail", "google", "selector1", "selector2"]
Resolver = Callable[[str, str], list[str]]


def public_resolver(name: str, rtype: str) -> list[str]:
    r = dns.resolver.Resolver()
    r.lifetime = 6.0
    try:
        answer = r.resolve(name, rtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.Timeout:
        raise RuntimeError(f"DNS timeout for {rtype} {name}") from None
    out = []
    for rec in answer:
        if rtype == "TXT":
            out.append(b"".join(rec.strings).decode("utf-8", "replace"))
        elif rtype == "MX":
            out.append(f"{rec.preference} {str(rec.exchange).rstrip('.')}")
        else:
            out.append(rec.to_text())
    return out


def check_public(domain: str, resolver: Resolver = public_resolver, dkim_selectors: list[str] | None = None) -> dict:
    findings: list[str] = []
    mx = resolver(domain, "MX")
    if not mx:
        findings.append("ERROR: no MX record - the domain cannot receive mail")

    txt = resolver(domain, "TXT")
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    if not spf:
        findings.append("ERROR: no SPF record (TXT v=spf1 ...) on the domain")
    elif len(spf) > 1:
        findings.append("ERROR: more than one SPF record - receivers treat this as a permanent error")
    else:
        s = spf[0].lower()
        if s.rstrip().endswith("+all"):
            findings.append("ERROR: SPF ends with +all, which authorises the whole internet")
        elif s.rstrip().endswith("?all"):
            findings.append("WARN: SPF ends with ?all (neutral); prefer ~all or -all")
        lookups = len(re.findall(r"\b(include:|a\b|a:|mx\b|mx:|ptr|exists:|redirect=)", s))
        if lookups > 10:
            findings.append(f"WARN: SPF has about {lookups} DNS-lookup mechanisms (limit is 10)")

    dmarc_txt = [t for t in resolver(f"_dmarc.{domain}", "TXT") if t.lower().startswith("v=dmarc1")]
    dmarc_policy = None
    if not dmarc_txt:
        findings.append("WARN: no DMARC record at _dmarc." + domain)
    else:
        m = re.search(r"\bp\s*=\s*(\w+)", dmarc_txt[0], re.I)
        dmarc_policy = m.group(1).lower() if m else None
        if dmarc_policy == "none":
            findings.append("INFO: DMARC policy is p=none (monitoring only)")

    dkim = {}
    for sel in dkim_selectors or DEFAULT_DKIM_SELECTORS:
        recs = [t for t in resolver(f"{sel}._domainkey.{domain}", "TXT") if "p=" in t]
        if recs:
            dkim[sel] = recs[0][:80] + ("..." if len(recs[0]) > 80 else "")
    if not dkim:
        findings.append("WARN: no DKIM key found at the common selectors (DirectAdmin uses 'x')")

    mail_host = resolver(f"mail.{domain}", "A")
    if not mail_host:
        findings.append(f"INFO: mail.{domain} has no A record")

    return {
        "domain": domain,
        "mx": mx,
        "spf": spf,
        "dmarc": dmarc_txt,
        "dmarc_policy": dmarc_policy,
        "dkim": dkim,
        "mail_host_a": mail_host,
        "findings": findings or ["OK: MX, SPF, DKIM and DMARC all present"],
    }


def check_da_zone(zone_text: str, domain: str) -> dict:
    """Presence checks against the DirectAdmin-hosted zone text (bind format)."""
    lines = [ln for ln in zone_text.replace("\r", "").split("\n") if ln.strip() and not ln.strip().startswith(";")]
    low = [ln.lower() for ln in lines]
    has = {
        "mx": any(re.search(r"\s(in\s+)?mx\s", ln) for ln in low),
        "spf": any("v=spf1" in ln for ln in low),
        "dkim": any("_domainkey" in ln and ("v=dkim1" in ln or "p=" in ln) for ln in low),
        "dmarc": any(ln.startswith("_dmarc") and "v=dmarc1" in ln for ln in low),
    }
    return {"domain": domain, "records_present": has, "record_lines": len(lines)}


def compare(public: dict, da: dict | None) -> list[str]:
    if not da:
        return []
    notes = []
    pres = da["records_present"]
    pub = {"mx": bool(public["mx"]), "spf": bool(public["spf"]), "dkim": bool(public["dkim"]), "dmarc": bool(public["dmarc"])}
    for k in ("mx", "spf", "dkim", "dmarc"):
        if pres[k] and not pub[k]:
            notes.append(
                f"NOTE: {k.upper()} exists in the DirectAdmin zone but not in public DNS - the domain's nameservers "
                "are probably elsewhere (registrar, Cloudflare, Vercel); copy the record there"
            )
    return notes
