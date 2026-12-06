"""Evidence-based signatures, independent from the detection engine."""
import json
import re
from pathlib import Path

from bs4 import BeautifulSoup

from utils import Context, LookupFailure, issue, result

SIGNATURES = Path(__file__).resolve().parent.parent / "data" / "signatures.json"
CATEGORIES = ("CMS", "Frontend Framework", "Backend Technology", "Web Server", "CDN",
              "JavaScript Libraries", "Analytics", "Website Builder", "E-commerce Platform")


def detect(html: str, headers, cookies: str, cnames: list[str], signatures: list[dict]) -> list[dict]:
    soup = BeautifulSoup(html, "html.parser")
    meta = {str(tag.get("name") or tag.get("property") or "").lower(): str(tag.get("content", ""))
            for tag in soup.find_all("meta")}
    scripts = "\n".join(str(tag.get("src", "")) for tag in soup.find_all("script"))
    headers = {k.lower(): v for k, v in headers.items()}
    sources = {"html": html, "script": scripts, "cookie": cookies, "dns": "\n".join(cnames)}
    detections = []
    for signature in signatures:
        evidence, versions = [], set()
        for rule in signature["rules"]:
            source, key = rule["source"], rule.get("key", "").lower()
            value = headers.get(key, "") if source == "header" else meta.get(key, "") if source == "meta" else sources.get(source, "")
            match = re.search(rule["pattern"], value, re.I | re.M)
            if match:
                # Cookie values may contain session identifiers: show names only.
                snippet = match.group(0)[:120] if source != "cookie" else match.group(0).split("=")[0].lstrip("; ") + " cookie name"
                evidence.append(f"{source}{':' + key if key else ''}: {snippet}")
                group = rule.get("version_group")
                if group and match.group(group):
                    versions.add(match.group(group))
        if evidence:
            detections.append({"Technology": signature["name"], "Category": signature["category"],
                               "Version": ", ".join(sorted(versions)) or "Not Found", "Evidence": evidence})
    return detections


async def lookup(ctx: Context) -> dict:
    output = result("TECHNOLOGY DETECTION", ctx.target.host)
    try:
        response = await ctx.page()
        html, problems = await ctx.rendered(response)
        output["issues"].extend(problems)
        cnames = []
        try:
            cnames = await ctx.dns(ctx.target.host, "CNAME")
        except LookupFailure as exc:
            issue(output, "DNS CNAME", exc)
        try:
            signatures = json.loads(SIGNATURES.read_text(encoding="utf-8"))
            rows = detect(html, response.headers, "; ".join(response.headers.get_list("set-cookie")), cnames, signatures)
        except (OSError, ValueError, KeyError, TypeError, re.error) as exc:
            raise LookupFailure("Unavailable", f"Invalid signature file: {type(exc).__name__}") from exc
        output["fields"] = {"Domain": ctx.target.host, "URL": str(response.url),
                            "Evidence": "Public signatures; headers can be changed or spoofed"}
        for category in CATEGORIES:
            output["sections"][category] = [{k: v for k, v in row.items() if k != "Category"}
                                                for row in rows if row["Category"] == category]
        output["sources"] = [str(response.url), f"DNS CNAME: {ctx.target.host}"]
        output["status"] = ("Partial" if problems or output["issues"] else "OK") if rows else (
            "Unavailable" if problems or output["issues"] else "Not Found")
    except LookupFailure as exc:
        issue(output, ctx.target.url, exc)
        output["status"] = exc.status
    return output
