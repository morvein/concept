"""Passive candidate discovery, followed only by DNS validation."""
import asyncio
import os
from collections import defaultdict
from urllib.parse import urlencode, urljoin, urlsplit

from bs4 import BeautifulSoup

from utils import Context, LookupFailure, failure_status, hostname, issue, result

MAX_CANDIDATES = 1000


async def lookup(ctx: Context) -> dict:
    output = result("SUBDOMAIN SEARCH", ctx.target.root)
    candidates = defaultdict(set)
    completed = 0
    truncated = False

    def add(name: str, source: str):
        nonlocal truncated
        name = name.strip().lower()
        if name.startswith("*."):
            name = name[2:]
            source += " (wildcard base; not a concrete certificate hostname)"
        try:
            name = hostname(name)
        except ValueError:
            return
        if name == ctx.target.root or not name.endswith("." + ctx.target.root):
            return
        if len(candidates) >= MAX_CANDIDATES and name not in candidates:
            truncated = True
            return
        candidates[name].add(source)

    async def certificates():
        nonlocal completed
        url = "https://crt.sh/?" + urlencode({"q": "%." + ctx.target.root, "output": "json"})
        try:
            rows = await ctx.json(url)
            if not isinstance(rows, list):
                raise LookupFailure("Unavailable", "crt.sh returned a non-array response.")
            for row in rows:
                for name in str(row.get("name_value", "")).splitlines():
                    add(name, "crt.sh")
            completed += 1
            output["sources"].append(url)
        except LookupFailure as exc:
            issue(output, url, exc)

    async def archives():
        nonlocal completed, truncated
        key = os.environ.get("URLSCAN_API_KEY")
        params = {"q": "page.domain:" + ctx.target.root, "size": 100}
        for index in range(5):
            url = "https://urlscan.io/api/v1/search/?" + urlencode(params)
            try:
                data = await ctx.json(url, headers={"API-Key": key} if key else None)
                if not isinstance(data, dict) or not isinstance(data.get("results"), list):
                    raise LookupFailure("Unavailable", "Invalid urlscan search response.")
                rows = data["results"]
                output["sources"].append(url)
                if data.get("search_date_limit_days") is not None:
                    output["fields"]["urlscan History"] = f"Limited by source to {data['search_date_limit_days']} days"
                for row in rows:
                    add(str(row.get("page", {}).get("domain", "")), "urlscan.io")
                    for section in ("page", "task"):
                        value = row.get(section, {}).get("url", "")
                        add(urlsplit(value).hostname or "", "urlscan.io")
                if len(rows) < 100:
                    completed += 1
                    break
                sort = rows[-1].get("sort")
                if index == 4 or not sort:
                    truncated = True
                    completed += 1
                    break
                params["search_after"] = ",".join(map(str, sort))
            except LookupFailure as exc:
                if exc.status == "Unavailable" and "HTTP 403" in exc.detail and not key:
                    exc = LookupFailure("API Key Required", "urlscan rejected unauthenticated search; set optional URLSCAN_API_KEY.")
                issue(output, url, exc)
                break

    async def links():
        nonlocal completed
        try:
            page = await ctx.home()
            soup = BeautifulSoup(page.text, "html.parser")
            for tag in soup.find_all(["a", "link", "script", "img"]):
                value = tag.get("href") or tag.get("src")
                if value:
                    add(urlsplit(urljoin(str(page.url), value)).hostname or "", str(page.url))
            completed += 1
            output["sources"].append(str(page.url))
        except LookupFailure as exc:
            issue(output, "Public website links", exc)

    await asyncio.gather(certificates(), archives(), links())
    rows = []
    # Small batches keep large certificates from spawning unbounded DNS tasks.
    names = sorted(candidates)
    for start in range(0, len(names), 16):
        batch = names[start:start + 16]
        resolutions = await asyncio.gather(*(ctx.addresses(name) for name in batch))
        for name, (addresses, problems) in zip(batch, resolutions):
            state = "Resolved" if addresses else failure_status(problems) if problems else "Unresolved"
            rows.append({"Subdomain": name, "IPv4": [x for x in addresses if ":" not in x] or "-",
                         "IPv6": [x for x in addresses if ":" in x] or "-", "Status": state,
                         "Sources": sorted(candidates[name])})
            output["issues"].extend({**x, "source": name + " / " + x["source"]} for x in problems)
    output["fields"].update({"Domain": ctx.target.root, "Total Found": len(rows),
                             "DNS Resolved": sum(row["Status"] == "Resolved" for row in rows),
                             "Coverage": "Passive sources; completeness is not guaranteed"})
    output["sections"] = {"Resolved": [x for x in rows if x["Status"] == "Resolved"],
                          "Historical / Unresolved": [x for x in rows if x["Status"] == "Unresolved"],
                          "DNS Unavailable": [x for x in rows if x["Status"] not in {"Resolved", "Unresolved"}]}
    if truncated:
        issue(output, "Discovery limits", LookupFailure("Unavailable", "Results limited to 1,000 candidates / 500 urlscan records."))
    output["status"] = ("Partial" if output["issues"] else "OK") if rows else (
        "Partial" if completed and output["issues"] else "Not Found" if completed else failure_status(output["issues"]))
    return output
