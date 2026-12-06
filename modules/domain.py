"""Domain RDAP, with a bounded port-43 fallback discovered through IANA."""
import asyncio
import re
from datetime import datetime, timezone

from utils import Context, LookupFailure, issue, result, vcard, walk_entities


def age(value: str) -> str:
    try:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        days = (datetime.now(timezone.utc) - date).days
        return f"{days // 365} years, {days % 365} days ({days} days)" if days >= 0 else "Unavailable"
    except ValueError:
        return "Unavailable"


def parse_rdap(data: dict, domain: str) -> dict:
    dates = {event.get("eventAction"): event.get("eventDate") for event in data.get("events", [])}
    registrar, registrant = [], []
    redacted = bool(data.get("redacted")) or "redact" in str(data.get("notices", [])).lower()
    for ent in walk_entities(data):
        roles = ent.get("roles", [])
        if "registrar" in roles:
            registrar.extend(vcard(ent, "fn") or vcard(ent, "org"))
        if "registrant" in roles:
            registrant.extend(vcard(ent, "org"))  # Do not expose individual registrants.
            redacted |= "redact" in str(ent).lower()
    dnssec = data.get("secureDNS", {})
    signed = dnssec.get("delegationSigned")
    if signed is None:
        signed = dnssec.get("zoneSigned")
    return {"Domain": data.get("ldhName", domain), "Registrar": list(dict.fromkeys(registrar)) or "Not Found",
            "Created": dates.get("registration") or "Not Found", "Updated": dates.get("last changed") or "Not Found",
            "Expires": dates.get("expiration") or "Not Found", "Domain Age": age(dates["registration"]) if dates.get("registration") else "Not Found",
            "Status": data.get("status") or "Not Found", "DNSSEC": "Signed" if signed is True else "Unsigned" if signed is False else "Not Found",
            "Registrant Organization": list(dict.fromkeys(registrant)) or ("Redacted" if redacted else "Not Found"),
            "Nameservers": sorted({x.get("ldhName", "").lower().rstrip(".") for x in data.get("nameservers", []) if x.get("ldhName")}) or "Not Found"}


async def whois_query(ctx: Context, server: str, query: str) -> str:
    addresses = await ctx.safe_addresses(server)
    writer = None
    try:
        async with asyncio.timeout(ctx.timeout):
            reader, writer = await asyncio.open_connection(addresses[0], 43)
            writer.write((query + "\r\n").encode("ascii"))
            await writer.drain()
            chunks, size = [], 0
            while chunk := await reader.read(8192):
                size += len(chunk)
                if size > 512 * 1024:
                    raise LookupFailure("Unavailable", "WHOIS response exceeds 512 KiB.")
                chunks.append(chunk)
            return b"".join(chunks).decode("utf-8", errors="replace")
    except TimeoutError as exc:
        raise LookupFailure("Timeout", f"WHOIS: {server}") from exc
    except OSError as exc:
        raise LookupFailure("Unavailable", f"WHOIS {server}: {type(exc).__name__}") from exc
    finally:
        if writer:
            writer.close()
            await writer.wait_closed()


def parse_whois(text: str, domain: str) -> dict:
    fields = {"Domain": domain}
    patterns = {
        "Registrar": r"(?:registrar|sponsoring registrar)",
        "Created": r"(?:creation date|created|created on|registered|registration time|registered on)",
        "Updated": r"(?:updated date|last modified|changed|modified|last updated)",
        "Expires": r"(?:registry expiry date|registrar registration expiration date|expiry date|paid-till|expiration date|expires)",
        "Status": r"(?:domain status|status|state)", "Nameservers": r"(?:name server|nserver|nameserver)",
        "DNSSEC": r"dnssec", "Registrant Organization": r"(?:registrant organization|org|organisation)"}
    for field, pattern in patterns.items():
        values = re.findall(r"^[ \t]*" + pattern + r"[ \t]*:[ \t]*([^\r\n]+)$", text, re.I | re.M)
        fields[field] = list(dict.fromkeys(x.strip() for x in values)) or "Not Found"
        if isinstance(fields[field], list):
            fields[field] = [value for value in fields[field] if value] or "Not Found"
    if isinstance(fields["Nameservers"], list):
        fields["Nameservers"] = sorted({value.split()[0].lower().rstrip(".") for value in fields["Nameservers"]})
    created = fields["Created"]
    fields["Domain Age"] = age(created[0]) if isinstance(created, list) else "Not Found"
    if re.search(r"redacted|data protected|not disclosed", str(fields["Registrant Organization"]), re.I):
        fields["Registrant Organization"] = "Redacted"
    return fields


async def fallback(ctx: Context) -> tuple[dict, list[str]]:
    tld = ctx.target.root.rsplit(".", 1)[-1]
    discovery = await whois_query(ctx, "whois.iana.org", tld)
    match = re.search(r"^whois:\s*([a-z0-9.-]+)\s*$", discovery, re.I | re.M)
    if not match:
        raise LookupFailure("Unavailable", "IANA advertises no WHOIS server for this TLD.")
    server = match.group(1)
    text = await whois_query(ctx, server, ctx.target.root)
    if re.search(r"rate.?limit|quota exceeded|too many queries", text, re.I):
        raise LookupFailure("Rate Limited", f"WHOIS: {server}")
    if re.search(r"no match|not found|no entries found|no data found", text, re.I):
        raise LookupFailure("Not Found", f"WHOIS: {ctx.target.root}")
    fields = parse_whois(text, ctx.target.root)
    if all(value == "Not Found" for key, value in fields.items() if key != "Domain"):
        raise LookupFailure("Unavailable", "WHOIS format was not recognized; no registration fields parsed.")
    return fields, ["whois://whois.iana.org/" + tld, f"whois://{server}/{ctx.target.root}"]


async def lookup(ctx: Context) -> dict:
    output = result("DOMAIN LOOKUP", ctx.target.root)
    source = "https://data.iana.org/rdap/dns.json"
    try:
        source = await ctx.rdap_url(ctx.target.root, "domain")
        data = await ctx.json(source)
        if not isinstance(data, dict) or data.get("objectClassName") != "domain":
            raise LookupFailure("Unavailable", "Invalid RDAP domain response.")
        output["fields"] = parse_rdap(data, ctx.target.root)
        output["sources"] = ["https://data.iana.org/rdap/dns.json", source]
        output["fields"]["Method"] = "RDAP"
    except LookupFailure as exc:
        issue(output, source, exc)
        # Do not bypass quotas, authentication or an authoritative not-found.
        if exc.status in {"Rate Limited", "API Key Required", "Not Found"}:
            output["status"] = exc.status
            return output
        try:
            output["fields"], output["sources"] = await fallback(ctx)
            output["fields"]["Method"] = "WHOIS fallback"
            output["status"] = "Partial"
        except LookupFailure as fallback_error:
            issue(output, "WHOIS fallback", fallback_error)
            output["status"] = fallback_error.status
    return output
