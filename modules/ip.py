"""DNS, IP RDAP, RIPEstat and approximate geolocation."""
import asyncio
import ipaddress

import dns.reversename

from utils import Context, LookupFailure, failure_status, issue, public_ip, result, vcard, walk_entities

# Only providers with specific evidence are labelled; the origin stays unknown.
CDN_ASNS = {"13335": "Cloudflare", "20940": "Akamai", "16625": "Akamai",
            "54113": "Fastly", "16509": "Amazon network (may include CloudFront)",
            "14618": "Amazon network (may include CloudFront)"}


async def inspect_address(ctx: Context, address: str) -> dict:
    row = {"IP": address, "Family": f"IPv{ipaddress.ip_address(address).version}"}
    sources, problems = [], []
    if not public_ip(address):
        return {**row, "Status": "Unavailable", "Note": "Special-use address; external lookups blocked."}

    async def rdap():
        url = await ctx.rdap_url(address, "ip")
        return url, await ctx.json(url)

    ptr = str(dns.reversename.from_address(address))
    ripe = f"https://stat.ripe.net/data/prefix-overview/data.json?resource={address}"
    geo = f"https://ipapi.co/{address}/json/"
    results = await asyncio.gather(ctx.dns(ptr, "PTR"), rdap(), ctx.json(ripe), ctx.json(geo), return_exceptions=True)
    labels = [f"DNS PTR {address}", "IANA / IP RDAP", ripe, geo]
    rdap_data, ripe_data, geo_data = {}, {}, {}
    missing = {}
    for index, value in enumerate(results):
        if isinstance(value, LookupFailure):
            problems.append({"source": labels[index], "status": value.status, "detail": value.detail})
            missing[index] = value.status
        elif isinstance(value, Exception):
            problems.append({"source": labels[index], "status": "Unavailable", "detail": type(value).__name__})
            missing[index] = "Unavailable"
        elif index == 0:
            row["Reverse DNS"] = ", ".join(value) or "Not Found"
            sources.append(labels[index])
        elif index == 1:
            source, rdap_data = value
            sources.append(source)
        elif index == 2:
            if value.get("status") != "ok" or not isinstance(value.get("data"), dict):
                problems.append({"source": ripe, "status": "Unavailable", "detail": "Invalid RIPEstat response."})
                missing[index] = "Unavailable"
            else:
                ripe_data = value["data"]
                sources.append(ripe)
        else:
            if value.get("error"):
                reason = str(value.get("reason", ""))
                status = "Rate Limited" if "limit" in reason.lower() else "Unavailable"
                problems.append({"source": geo, "status": status, "detail": reason or "Geolocation unavailable."})
                missing[index] = status
            else:
                geo_data = value
                sources.append(geo)
    asns = ripe_data.get("asns", [])
    row.setdefault("Reverse DNS", missing.get(0, "Not Found"))
    row["ASN"] = ", ".join("AS" + str(x["asn"]) for x in asns if x.get("asn")) or geo_data.get("asn") or missing.get(2) or missing.get(3, "Not Found")
    holders = ", ".join(x["holder"] for x in asns if x.get("holder"))
    orgs = [name for ent in walk_entities(rdap_data) for name in vcard(ent, "org")]
    row["Organization"] = ", ".join(dict.fromkeys(orgs)) or geo_data.get("org") or missing.get(1) or missing.get(3, "Not Found")
    row["Network Name"] = rdap_data.get("name") or missing.get(1, "Not Found")
    row["ISP / Network"] = holders or geo_data.get("org") or missing.get(2) or missing.get(3, "Not Found")
    row["Hosting Provider"] = "Not Found (network ownership alone does not prove hosting)"
    for key, field in (("Country", "country_name"), ("Region", "region"), ("City", "city")):
        row[key + " (approx.)"] = geo_data.get(field) or missing.get(3, "Not Found")
    detected = [CDN_ASNS[str(x["asn"])] for x in asns if str(x.get("asn")) in CDN_ASNS]
    # Amazon's ASN alone is insufficient evidence of CloudFront.
    detected.append(CDN_ASNS.get(str(geo_data.get("asn", "")).removeprefix("AS"), ""))
    confirmed = sorted({x for x in detected if x and not x.startswith("Amazon")})
    row["CDN / Proxy"] = ", ".join(confirmed) or "Not Found (not proof of absence)"
    if confirmed:
        row["Hosting Provider"] = ", ".join(confirmed) + " edge network; origin unknown"
        row["Origin IP"] = "Unavailable; public DNS exposes the CDN edge, not the origin"
    row["Status"] = "Partial" if problems else "OK"
    row["Sources"], row["Issues"] = sources, problems
    return row


async def lookup(ctx: Context) -> dict:
    output = result("IP LOOKUP", ctx.target.host)
    addresses, problems = await ctx.addresses(ctx.target.host)
    output["issues"].extend(problems)
    output["fields"] = {"Domain": ctx.target.host,
                        "IPv4": [x for x in addresses if ":" not in x] or "Not Found",
                        "IPv6": [x for x in addresses if ":" in x] or "Not Found"}
    output["sources"] = [f"DNS A / AAAA: {ctx.target.host}"]
    rows = await asyncio.gather(*(inspect_address(ctx, ip) for ip in addresses))
    for row in rows:
        output["sources"].extend(row.pop("Sources", []))
        output["issues"].extend(row.pop("Issues", []))
        if row.get("Status") == "Unavailable":
            issue(output, row["IP"], LookupFailure("Unavailable", row["Note"]))
    output["sections"]["IP Addresses"] = rows
    output["fields"]["Location"] = "Approximate IP geolocation; may locate a CDN edge"
    if not addresses:
        output["status"] = failure_status(problems, "Not Found") if problems else "Not Found"
    elif output["issues"]:
        output["status"] = "Partial"
    return output
