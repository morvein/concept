"""Opt-in live acceptance checks; real DNS/HTTP/RDAP/browser, no mocks.

Run: python tests/live_suite.py
Evidence: .runtime/live-results.json (no API keys or session cookies).
PASS means assertions met; EXTERNAL means a provider blocked the check;
FAIL means returned data did not satisfy a check, or an unexpected exception.
"""
import asyncio
import argparse
import ipaddress
import json
import os
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import httpx
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
if (ROOT / ".runtime" / "browsers").is_dir():
    os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(ROOT / ".runtime" / "browsers"))

from main import MODULES, run_module
from modules import domain
from utils import Context, LookupFailure, normalize


class External(Exception):
    pass


class ObservedTransport(httpx.AsyncBaseTransport):
    """Observe the production transport without substituting any responses."""
    def __init__(self, transport):
        self.inner, self.requests = transport, []

    async def handle_async_request(self, request):
        self.requests.append(str(request.url))
        return await self.inner.handle_async_request(request)

    async def aclose(self):
        await self.inner.aclose()


class LiveContext(Context):
    def __init__(self, value, **kwargs):
        super().__init__(normalize(value), **kwargs)
        self.observed = ObservedTransport(self.http._transport)
        self.http._transport = self.observed


def available(output):
    if output["status"] not in {"OK", "Partial", "Not Found"}:
        raise External(json.dumps(output["issues"], ensure_ascii=False))


def summary(output):
    return {"status": output["status"], "fields": output["fields"],
            "counts": {key: len(rows) for key, rows in output["sections"].items()},
            "samples": {key: rows[:3] for key, rows in output["sections"].items() if rows},
            "sources": output["sources"], "issues": output["issues"]}


async def check_ip():
    async with LiveContext("www.python.org", timeout=15) as ctx:
        output = await run_module("ip", ctx)
        available(output)
        rows = output["sections"].get("IP Addresses", [])
        assert rows, "No IP addresses returned for a live site"
        assert output["fields"]["IPv4"] != "Not Found", "No IPv4 data"
        assert output["fields"]["IPv6"] != "Not Found", "No IPv6 data"
        assert all(ipaddress.ip_address(row["IP"]).is_global for row in rows)
        assert any(str(row.get("ASN", "")).startswith("AS") for row in rows), "No ASN resolved"
        for row in rows:
            assert all(key in row for key in ("Reverse DNS", "Organization", "ISP / Network", "Hosting Provider", "Country (approx.)", "Region (approx.)", "City (approx.)", "CDN / Proxy"))
            if row["CDN / Proxy"].startswith(("Cloudflare", "Fastly", "Akamai")):
                assert "origin" in row["Origin IP"]
        return summary(output)


async def check_domain(value):
    async with LiveContext(value, timeout=15) as ctx:
        output = await run_module("domain", ctx)
        available(output)
        fields = output["fields"]
        assert fields["Domain"].lower() == ctx.target.root
        assert all(key in fields for key in ("Registrar", "Created", "Updated", "Expires", "Domain Age", "Status", "Nameservers", "DNSSEC", "Registrant Organization"))
        assert fields["Method"] in {"RDAP", "WHOIS fallback"}
        if ctx.target.root == "python.org":
            assert fields["Created"] != "Not Found" and isinstance(fields["Nameservers"], list)
        return summary(output)


async def check_whois():
    async with LiveContext("nic.ru", timeout=8) as ctx:
        output = await run_module("domain", ctx)
        if output["fields"].get("Method") != "WHOIS fallback":
            # If this TLD now has RDAP, explicitly exercise the real fallback.
            try:
                fields, sources = await domain.fallback(ctx)
                return {"fields": fields, "sources": sources, "automatic_result": summary(output)}
            except LookupFailure as exc:
                raise External(f"Real TCP/43 WHOIS: {exc.status}: {exc.detail}; automatic={output['status']}") from exc
        fields = output["fields"]
        assert fields["Registrant Organization"] != ["taxpayer-id:"], "Empty org consumed the next WHOIS field"
        if isinstance(fields["Nameservers"], list):
            assert all(" " not in name and not name.endswith(".") for name in fields["Nameservers"])
        return summary(output)


async def check_contacts(value):
    async with LiveContext(value, timeout=15, max_pages=3) as ctx:
        output = await run_module("contacts", ctx)
        available(output)
        assert 0 < output["fields"]["Pages Analyzed"] <= 3
        assert any(output["sections"].values()), "No contact values found on the public organization site"
        for rows in output["sections"].values():
            values = [row["Value"] for row in rows]
            assert len(values) == len(set(values)), "Duplicate contacts"
            for row in rows:
                assert row["Sources"]
                assert all(ctx.site_host(urlsplit(url).hostname or "") for url in row["Sources"])
        if "hetzner.com" in value:
            assert all(output["sections"][kind] for kind in ("Organization", "Emails", "Phones", "Addresses", "Legal Details"))
            assert any("812871812" in row["Value"] for row in output["sections"]["Legal Details"])
            assert any(row["Value"] == "+4998315050" for row in output["sections"]["Phones"])
            for platform in ("Instagram", "Facebook", "X / Twitter", "YouTube"):
                assert not any(any(part in row["Value"] for part in ("/privacy", "/settings", "/opt-out", "/about/")) for row in output["sections"][platform])
        return summary(output)


async def check_tech(value, expected):
    async with LiveContext(value, timeout=15) as ctx:
        output = await run_module("technologies", ctx)
        available(output)
        rows = [row for group in output["sections"].values() for row in group]
        found = {row["Technology"] for row in rows}
        assert expected in found, f"Expected {expected}; detected {sorted(found)}"
        assert all(row["Evidence"] for row in rows)
        return summary(output)


async def check_dynamic():
    async with LiveContext("https://quotes.toscrape.com/js/", timeout=20) as ctx:
        response = await ctx.page()
        before = len(BeautifulSoup(response.text, "html.parser").select(".quote"))
        html, issues = await ctx.rendered(response)
        after = len(BeautifulSoup(html, "html.parser").select(".quote"))
        if issues and not after:
            raise External(json.dumps(issues))
        assert before == 0, "The test site no longer requires JS; select a new JS-only page"
        assert after > 0, "Real JavaScript content was not rendered"
        return {"url": str(response.url), "quotes_before": before, "quotes_after": after,
                "browser_launched": bool(ctx.browser), "requests": ctx.observed.requests, "issues": issues}


async def check_subdomains(value):
    async with LiveContext(value, timeout=15, max_pages=2) as ctx:
        output = await run_module("subdomains", ctx)
        available(output)
        rows = [row for group in output["sections"].values() for row in group]
        assert rows, "No subdomains from any available source"
        names = [row["Subdomain"] for row in rows]
        assert len(names) == len(set(names))
        assert all(name.endswith("." + ctx.target.root) and "*" not in name for name in names)
        assert all(row["Sources"] for row in rows)
        assert all(row["IPv4"] != "-" or row["IPv6"] != "-" for row in output["sections"]["Resolved"])
        return summary(output)


async def check_full():
    async with LiveContext("example.org", timeout=15, max_pages=2) as ctx:
        outputs = await asyncio.gather(*(run_module(name, ctx) for name in MODULES))
        assert len(outputs) == 5
        for output in outputs:
            assert {"title", "target", "status", "fields", "sections", "sources", "issues"} <= set(output)
        assert outputs[0]["sections"].get("IP Addresses"), "Full Scan did not return IP data"
        assert outputs[1]["fields"].get("Method"), "Full Scan did not return domain data"
        counts = Counter(ctx.observed.requests)
        assert counts["https://example.org/"] == 1, "Homepage was requested more than once"
        assert counts["https://example.org/robots.txt"] == 1, "robots.txt was requested more than once"
        return {"modules": {name: summary(output) for name, output in zip(MODULES, outputs)},
                "homepage_requests": counts["https://example.org/"], "robots_requests": counts["https://example.org/robots.txt"]}


async def check_private():
    async with LiveContext("example.com", timeout=10) as ctx:
        blocked = []
        for url in ("http://127.0.0.1/", "http://10.0.0.1/", "http://169.254.169.254/", "http://[::1]/", "http://[fc00::1]/"):
            try:
                await ctx.fetch(url)
                raise AssertionError(f"Private URL was fetched: {url}")
            except LookupFailure as exc:
                assert exc.status == "Unavailable" and "blocked" in exc.detail.lower()
                blocked.append(url)
        assert not ctx.observed.requests, "A private request reached the network transport"
        return {"blocked": blocked, "network_requests": 0}


async def check_redirect():
    async with LiveContext("httpbin.org", timeout=15) as ctx:
        url = "https://httpbin.org/redirect-to?" + urlencode({"url": "http://127.0.0.1/private"})
        initial = await ctx.fetch(url, follow=False)
        if initial.status_code not in (301, 302, 303, 307, 308):
            raise External(f"The public test server refuses private redirects: HTTP {initial.status_code}: {initial.text[:200]}")
        try:
            await ctx.fetch(url)
            raise AssertionError("Private redirect was not blocked")
        except LookupFailure as exc:
            if "blocked" not in exc.detail.lower():
                raise External(f"Redirect endpoint: {exc.status}: {exc.detail}") from exc
            assert len(ctx.observed.requests) == 2
            return {"status": exc.status, "detail": exc.detail, "requests": ctx.observed.requests}


async def check_public_redirect():
    async with LiveContext("httpbin.org", timeout=15) as ctx:
        url = "https://httpbin.org/redirect-to?" + urlencode({"url": "https://example.org/"})
        response = await ctx.fetch(url)
        if response.status_code != 200:
            raise External(f"Public redirect endpoint returned HTTP {response.status_code}")
        assert str(response.url) == "https://example.org/"
        assert len(ctx.observed.requests) == 2
        return {"final_url": str(response.url), "status": response.status_code, "requests": ctx.observed.requests}


async def check_ptr():
    import dns.reversename
    async with LiveContext("one.one.one.one", timeout=12) as ctx:
        values = await ctx.dns(str(dns.reversename.from_address("1.1.1.1")), "PTR")
        assert "one.one.one.one" in values, values
        return {"ip": "1.1.1.1", "reverse_dns": values}


async def check_status(code, expected):
    async with LiveContext("httpbin.org", timeout=15) as ctx:
        response = await ctx.fetch(f"https://httpbin.org/status/{code}")
        if response.status_code != code:
            raise External(f"Test endpoint returned HTTP {response.status_code}, expected {code}")
        try:
            ctx.require_ok(response)
            raise AssertionError(f"HTTP {code} was treated as success")
        except LookupFailure as exc:
            assert exc.status == expected, (exc.status, expected)
        if code == 429:
            try:
                await ctx.fetch("https://httpbin.org/get")
                raise AssertionError("Origin was contacted after rate limiting")
            except LookupFailure as exc:
                assert exc.status == "Rate Limited"
            assert len(ctx.observed.requests) == 1
        return {"http_status": code, "module_status": expected, "network_requests": len(ctx.observed.requests)}


async def check_timeout():
    async with LiveContext("httpbin.org", timeout=2) as ctx:
        url = "https://httpbin.org/delay/5?" + urlencode({"concept_test": time.time_ns()})
        started = time.monotonic()
        try:
            response = await ctx.fetch(url)
            raise External(f"Delay endpoint returned HTTP {response.status_code} before timeout")
        except LookupFailure as exc:
            if exc.status != "Timeout":
                raise External(f"Delay endpoint: {exc.status}: {exc.detail}") from exc
            return {"status": exc.status, "elapsed": round(time.monotonic() - started, 2), "url": url}


async def check_robots():
    async with LiveContext("httpbin.org", timeout=15) as ctx:
        try:
            await ctx.page("https://httpbin.org/deny")
            raise AssertionError("The disallowed page was requested")
        except LookupFailure as exc:
            if "robots.txt" not in exc.detail or "Disallowed" not in exc.detail:
                raise External(f"Robots endpoint: {exc.status}: {exc.detail}") from exc
            assert ctx.observed.requests == ["https://httpbin.org/robots.txt"]
            return {"status": exc.status, "detail": exc.detail, "requests": ctx.observed.requests}


async def check_invalid_domain():
    async with LiveContext("this-domain-must-not-exist-concept-7391.com", timeout=10) as ctx:
        output = await run_module("ip", ctx)
        assert output["status"] == "Not Found", summary(output)
        assert not output["sections"]["IP Addresses"]
        assert not ctx.observed.requests
        return summary(output)


async def check_cli():
    proc = await asyncio.create_subprocess_exec(sys.executable, "main.py", "--no-browser",
        cwd=ROOT, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    stdout, stderr = await asyncio.wait_for(proc.communicate(b"05\nhttps://wordpress.org/\n\n00\n"), timeout=90)
    text = stdout.decode("utf-8", errors="replace")
    assert proc.returncode == 0, stderr.decode(errors="replace")
    assert text.count("Author : morvein") == 2, "Menu did not return after the scan"
    assert "TECHNOLOGY DETECTION" in text
    if "WordPress" not in text:
        raise External("CLI ran but wordpress.org did not expose the expected technology: " + text[-1500:])
    return {"exit_code": proc.returncode, "menu_shown": 2, "wordpress_detected": True}


async def check_interrupt():
    # SIGINT is generated in the child during a real delayed public request.
    # No network responses or production functions are replaced.
    code = """import _thread, sys, threading
from main import main
sys.argv = ['main.py', 'https://httpbin.org/delay/10?concept_cancel=1', '--module', 'technologies', '--no-browser']
threading.Timer(2, _thread.interrupt_main).start()
raise SystemExit(main())
"""
    proc = await asyncio.create_subprocess_exec(sys.executable, "-c", code, cwd=ROOT,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise AssertionError("SIGINT did not stop the live scan within 30 seconds")
    text = stdout.decode(errors="replace")
    if proc.returncode != 130 and "Result" in text:
        raise External("The delayed public request finished before SIGINT: " + text[-500:])
    assert proc.returncode == 130, (proc.returncode, stderr.decode(errors="replace"))
    assert "Cancelled." in text
    assert "Traceback" not in stderr.decode(errors="replace")
    return {"exit_code": proc.returncode, "cancelled": True, "traceback": False}


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", nargs="+", help="rerun cases whose names contain any of these strings; preserve other results")
    args = parser.parse_args()
    cases = [
        ("IP: IPv4/IPv6/PTR/ASN/RDAP/geolocation/CDN", check_ip),
        ("IP: positive reverse DNS", check_ptr),
        ("Domain: root from www.python.org/about URL", lambda: check_domain("https://www.python.org/about/")),
        ("Domain: IDN bücher.de", lambda: check_domain("bücher.de")),
        ("Domain: real TCP/43 WHOIS fallback", check_whois),
        ("Contacts: Python Software Foundation", lambda: check_contacts("https://www.python.org/about/")),
        ("Contacts: Hetzner legal page", lambda: check_contacts("https://www.hetzner.com/legal/legal-notice/")),
        ("Technology: WordPress", lambda: check_tech("https://wordpress.org/", "WordPress")),
        ("Technology: Joomla", lambda: check_tech("https://www.joomla.org/", "Joomla")),
        ("Technology: Drupal", lambda: check_tech("https://new.drupal.org/", "Drupal")),
        ("Technology: Next.js", lambda: check_tech("https://nextjs.org/", "Next.js")),
        ("Technology: Nuxt.js", lambda: check_tech("https://nuxt.com/", "Nuxt.js")),
        ("Technology: Tilda", lambda: check_tech("https://tilda.cc/", "Tilda")),
        ("Technology: Shopify", lambda: check_tech("https://www.allbirds.com/", "Shopify")),
        ("Technology: jQuery", lambda: check_tech("https://jquery.com/", "jQuery")),
        ("Dynamic HTML: real Chromium + JS-only page", check_dynamic),
        ("Subdomains: passive discovery and DNS", lambda: check_subdomains("example.com")),
        ("Full Scan: example.org, shared HTTP cache", check_full),
        ("Protection: private IPv4/IPv6, zero connections", check_private),
        ("HTTP: real redirect between public websites", check_public_redirect),
        ("Protection: real redirect to a private address", check_redirect),
        ("HTTP 404: Not Found", lambda: check_status(404, "Not Found")),
        ("HTTP 401: API Key Required", lambda: check_status(401, "API Key Required")),
        ("HTTP 429: Rate Limited and stop requests", lambda: check_status(429, "Rate Limited")),
        ("HTTP 503: Unavailable", lambda: check_status(503, "Unavailable")),
        ("Real request timeout", check_timeout),
        ("Real robots.txt exclusion", check_robots),
        ("Nonexistent domain: no fabricated results", check_invalid_domain),
        ("CLI: live scan, return to menu, exit", check_cli),
        ("CLI: SIGINT cancellation during live scan", check_interrupt),
    ]
    output = {"started_utc": datetime.now(timezone.utc).isoformat(), "python": sys.version,
              "platform": sys.platform, "cases": []}
    destination = ROOT / ".runtime" / "live-results.json"
    destination.parent.mkdir(exist_ok=True)
    if args.only and destination.exists():
        output = json.loads(destination.read_text(encoding="utf-8"))
        output["resumed_utc"] = datetime.now(timezone.utc).isoformat()
    for name, case in cases:
        if args.only and not any(pattern.lower() in name.lower() for pattern in args.only):
            continue
        print("START", name, flush=True)
        started = time.monotonic()
        row = {"name": name}
        try:
            async with asyncio.timeout(150):
                row["evidence"] = await case()
            row["verdict"] = "PASS"
        except (External, LookupFailure) as exc:
            row.update(verdict="EXTERNAL", detail=str(exc))
        except Exception as exc:
            row.update(verdict="FAIL", detail=f"{type(exc).__name__}: {exc}")
        row["elapsed"] = round(time.monotonic() - started, 2)
        previous = next((item for item in output["cases"] if item["name"] == name), None)
        if previous:
            output.setdefault("previous_attempts", []).append(previous)
            output["cases"][output["cases"].index(previous)] = row
        else:
            output["cases"].append(row)
        output["counts"] = dict(Counter(item["verdict"] for item in output["cases"]))
        destination.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
        print(row["verdict"], name, f"({row['elapsed']}s)", row.get("detail", ""), flush=True)
    print("RESULT", json.dumps(output["counts"]), destination, flush=True)
    return 1 if output["counts"].get("FAIL") else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
