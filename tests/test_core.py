"""Deterministic tests: no live provider access and no personal data."""
import asyncio
import json
import unittest
from pathlib import Path
from unittest.mock import AsyncMock

import httpx

from main import analyze, run_module, MODULES
from modules import contacts, domain, ip, subdomains, technologies
from utils import Context, LookupFailure, PinnedTransport, Robots, normalize, public_ip


def response(url, html, code=200, headers=None):
    return httpx.Response(code, text=html, headers=headers or {"content-type": "text/html"}, request=httpx.Request("GET", url))


class ParsingTests(unittest.TestCase):
    def test_robots_specificity_wildcards_and_groups(self):
        robots = Robots("User-agent: *\nDisallow: /\nUser-agent: ConceptOSINT\nDisallow: /private/*\nAllow: /private/public\nDisallow: /*.pdf$\nCrawl-delay: 2.5\n")
        self.assertTrue(robots.permits("https://example.com/"))
        self.assertFalse(robots.permits("https://example.com/private/secret"))
        self.assertTrue(robots.permits("https://example.com/private/public/contact"))
        self.assertFalse(robots.permits("https://example.com/file.pdf"))
        self.assertEqual(robots.delay(), 2.5)

    def test_registrable_domain_and_idna(self):
        target = normalize("https://shop.example.co.uk/contact?lang=en#footer")
        self.assertEqual((target.host, target.root), ("shop.example.co.uk", "example.co.uk"))
        self.assertNotIn("#", target.url)
        self.assertEqual(normalize("пример.рф").root, "xn--e1afmkfd.xn--p1ai")

    def test_reject_invalid_inputs(self):
        for value in ("", "localhost", "127.0.0.1", "http://[::1]", "file:///etc/passwd", "co.uk",
                      "https://user:password@example.com", "https://example.com:8080", "a..com", "-a.com", "example.com\\evil", "a b.com"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize(value)

    def test_public_addresses(self):
        for value in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
                      "192.0.2.1", "::1", "fe80::1", "fc00::1", "2001:db8::1", "::ffff:8.8.8.8", "64:ff9b::808:808"):
            self.assertFalse(public_ip(value), value)
        self.assertTrue(public_ip("8.8.8.8"))
        self.assertTrue(public_ip("2606:4700:4700::1111"))

    def test_registration(self):
        data = {"ldhName": "example.com", "events": [{"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"}],
                "status": ["active"], "secureDNS": {"delegationSigned": False}, "redacted": [{}],
                "nameservers": [{"ldhName": "NS1.EXAMPLE.COM"}],
                "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]]}]}
        fields = domain.parse_rdap(data, "example.com")
        self.assertEqual(fields["Registrar"], ["Example Registrar"])
        self.assertEqual(fields["DNSSEC"], "Unsigned")
        self.assertEqual(fields["Registrant Organization"], "Redacted")
        self.assertIn("days", fields["Domain Age"])
        self.assertEqual(domain.age("not a date"), "Unavailable")

    def test_contact_provenance_inputs(self):
        html = '''<a href="mailto:hello@example.com">email</a><footer>hello@example.com</footer>
        <a href="tel:+1-202-555-0100">Call</a><a href="https://t.me/example_org">Telegram</a>
        <a href="https://eviltelegram.me/no">No</a><a href="https://facebook.com/sharer/sharer.php?u=x">Share</a>
        <a href="/контакты">Контакты</a><a href="/impressum">Impressum</a>
        <script type="application/ld+json">{"@graph":[{"@type":"Organization","legalName":"Example Ltd",
        "address":{"@type":"PostalAddress","streetAddress":"1 Example Road","addressLocality":"Test City"},
        "vatID":"GB123456789","sameAs":["https://linkedin.com/company/example"]},
        {"@type":"Person","name":"Private Person","telephone":"+12025550999"}]}</script>'''
        found, links = contacts.extract(html, "https://example.com/")
        self.assertEqual(found["Emails"], {"hello@example.com"})
        self.assertIn("+12025550100", found["Phones"])
        self.assertNotIn("+12025550999", found["Phones"])
        self.assertEqual(found["Organization"], {"Example Ltd"})
        self.assertIn("1 Example Road, Test City", found["Addresses"])
        self.assertEqual(found["Telegram"], {"https://t.me/example_org"})
        self.assertFalse(found.get("Facebook"))
        self.assertEqual(len(links), 2)

    def test_real_world_empty_whois_fields(self):
        fields = domain.parse_whois("org:           \ntaxpayer-id:   \nnserver: ns5.nic.ru. 31.177.67.100\ncreated: 1997-11-28T06:15:56Z\n", "nic.ru")
        self.assertEqual(fields["Registrant Organization"], "Not Found")
        self.assertEqual(fields["Nameservers"], ["ns5.nic.ru"])

    def test_real_world_legal_details_and_social_utility_links(self):
        html = '''<p>VAT Reg. No. DE 812871812</p><p>HRB 6089</p>
        <p>Tel.: +49 (0)9831 505-0</p>
        <a href="https://www.instagram.com/hetzner.online/">Instagram</a>
        <a href="https://www.facebook.com/settings?tab=ads">Settings</a>
        <a href="https://instagram.com/about/legal/privacy/">Privacy</a>
        <a href="https://help.twitter.com/de/privacy">Help</a>
        <a href="https://twitter.com/de/privacy">Privacy</a>
        <a href="https://youtube.com/opt-out">Opt out</a>'''
        found, _ = contacts.extract(html, "https://example.com/")
        self.assertIn("VAT Reg. No. DE 812871812", found["Legal Details"])
        self.assertIn("HRB 6089", found["Legal Details"])
        self.assertEqual(found["Phones"], {"+4998315050"})
        self.assertEqual(found["Instagram"], {"https://www.instagram.com/hetzner.online/"})
        for platform in ("Facebook", "X / Twitter", "YouTube"):
            self.assertFalse(found.get(platform))
        self.assertEqual(contacts.social_platform("https://x.com/it"), "X / Twitter")

    def test_signatures_with_evidence_and_no_guessing(self):
        rules = json.loads(technologies.SIGNATURES.read_text(encoding="utf-8"))
        rows = technologies.detect('<meta name="generator" content="WordPress 6.7"><script src="/jquery-3.7.1.min.js"></script>',
                                   {"Server": "nginx/1.26.2"}, "csrftoken=secret; sessionid=secret", [], rules)
        found = {row["Technology"]: row for row in rows}
        self.assertEqual(found["WordPress"]["Version"], "6.7")
        self.assertEqual(found["jQuery"]["Version"], "3.7.1")
        self.assertEqual(found["Nginx"]["Version"], "1.26.2")
        self.assertNotIn("Django", found)  # Generic CSRF/session cookies are insufficient.
        self.assertTrue(all(row["Evidence"] for row in rows))


class NetworkTests(unittest.IsolatedAsyncioTestCase):
    async def context(self, handler):
        ctx = Context(normalize("example.com"), dynamic=False)
        await ctx.http.aclose()
        ctx.http = httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False)
        ctx.delay = 0
        ctx.dns = AsyncMock(return_value=["8.8.8.8"])
        self.addAsyncCleanup(ctx.__aexit__, None, None, None)
        return ctx

    async def test_cache_coalesces_concurrent_requests(self):
        calls = []
        def handler(request):
            calls.append(str(request.url))
            return response(str(request.url), "ok")
        ctx = await self.context(handler)
        await asyncio.gather(*(ctx.fetch("https://example.com/") for _ in range(5)))
        self.assertEqual(len(calls), 1)

    async def test_private_redirect_is_never_requested(self):
        calls = []
        def handler(request):
            calls.append(str(request.url))
            return response(str(request.url), "", 302, {"location": "http://169.254.169.254/latest/meta-data/"})
        ctx = await self.context(handler)
        with self.assertRaises(LookupFailure) as failure:
            await ctx.fetch("https://example.com/")
        self.assertEqual(failure.exception.status, "Unavailable")
        self.assertEqual(len(calls), 1)

    async def test_mixed_public_private_dns_fails_closed(self):
        ctx = await self.context(lambda r: response(str(r.url), "must not be fetched"))
        async def dns_data(host, kind):
            return ["8.8.8.8"] if kind == "A" else ["::1"]
        ctx.dns = AsyncMock(side_effect=dns_data)
        with self.assertRaises(LookupFailure):
            await ctx.safe_addresses("example.com")

    async def test_rate_limit_stops_origin(self):
        calls = []
        def handler(request):
            calls.append(str(request.url))
            return response(str(request.url), "", 429, {"retry-after": "60"})
        ctx = await self.context(handler)
        first = await ctx.fetch("https://example.com/one")
        with self.assertRaises(LookupFailure) as failure:
            ctx.require_ok(first)
        self.assertEqual(failure.exception.status, "Rate Limited")
        with self.assertRaises(LookupFailure):
            await ctx.fetch("https://example.com/two")
        self.assertEqual(len(calls), 1)

    async def test_http_timeout_is_not_empty_result(self):
        def handler(request):
            raise httpx.ReadTimeout("fixture timeout", request=request)
        ctx = await self.context(handler)
        with self.assertRaises(LookupFailure) as failure:
            await ctx.fetch("https://example.com/")
        self.assertEqual(failure.exception.status, "Timeout")

    async def test_robots_disallow(self):
        calls = []
        def handler(request):
            calls.append(request.url.path)
            return response(str(request.url), "User-agent: *\nDisallow: /private\n", headers={"content-type": "text/plain"})
        ctx = await self.context(handler)
        with self.assertRaises(LookupFailure):
            await ctx.page("https://example.com/private")
        self.assertEqual(calls, ["/robots.txt"])

    async def test_http_connects_to_pinned_address(self):
        captured = []
        ctx = await self.context(lambda r: response(str(r.url), "unused"))
        ctx.safe_addresses = AsyncMock(return_value=["8.8.8.8"])
        transport = PinnedTransport(ctx)
        async def handler(request):
            captured.append(request)
            return response(str(request.url), "ok")
        transport.pools[("example.com", None, "https")] = httpx.MockTransport(handler)
        req = httpx.Request("GET", "https://example.com/")
        await transport.handle_async_request(req)
        await transport.aclose()
        self.assertEqual(captured[0].url.host, "8.8.8.8")
        self.assertEqual(captured[0].headers["host"], "example.com")
        self.assertEqual(captured[0].extensions["sni_hostname"], "example.com")

    async def test_contacts_page_limit_and_provenance(self):
        calls = []
        ctx = await self.context(lambda r: response(str(r.url), ""))
        ctx.max_pages = 2
        async def page(url):
            calls.append(url)
            return response(url, '<a href="/contact?lang=en">Contact</a><a href="/about">About</a><a href="https://external.com/contact">Contact</a><p>hello@example.com</p>')
        ctx.page = page
        output = await contacts.lookup(ctx)
        self.assertEqual(len(calls), 2)
        self.assertEqual(output["sections"]["Emails"][0]["Sources"], ["https://example.com/", "https://example.com/contact?lang=en"])

    async def test_passive_sources_and_dns_error_separation(self):
        ctx = await self.context(lambda r: response(str(r.url), ""))
        async def json_data(url, headers=None):
            if "crt.sh" in url:
                return [{"name_value": "*.example.com\nwww.example.com\nold.example.com\nwww.example.com\nforeignexample.com\nno.example.com.evil.com\ntimeout.example.com"}]
            return {"results": [{"page": {"domain": "www.example.com"}}]}
        ctx.json = json_data
        ctx.home = AsyncMock(return_value=response("https://example.com/", '<a href="https://www.example.com/">www</a>'))
        async def addresses(name):
            if name.startswith("timeout"):
                return [], [{"source": "DNS A", "status": "Timeout", "detail": "fixture"}]
            return (["8.8.8.8"] if name.startswith("www") else []), []
        ctx.addresses = addresses
        output = await subdomains.lookup(ctx)
        self.assertEqual(output["fields"]["Total Found"], 3)
        self.assertEqual(len(output["sections"]["Historical / Unresolved"]), 1)
        self.assertEqual(output["sections"]["DNS Unavailable"][0]["Status"], "Timeout")
        self.assertEqual(len(output["sections"]["Resolved"][0]["Sources"]), 3)

    async def test_domain_rdap_uses_root(self):
        ctx = await self.context(lambda r: response(str(r.url), ""))
        ctx.target = normalize("www.example.com")
        ctx.rdap_url = AsyncMock(return_value="https://rdap.example.net/domain/example.com")
        ctx.json = AsyncMock(return_value={"objectClassName": "domain", "ldhName": "example.com"})
        output = await domain.lookup(ctx)
        ctx.rdap_url.assert_awaited_once_with("example.com", "domain")
        self.assertEqual(output["fields"]["Method"], "RDAP")

    async def test_domain_whois_fallback(self):
        from unittest.mock import patch
        ctx = await self.context(lambda r: response(str(r.url), ""))
        ctx.rdap_url = AsyncMock(side_effect=LookupFailure("Unavailable", "No RDAP"))
        text = "Registrar: Example Registrar\nCreated: 2000-01-01\nName Server: ns1.example.com\n"
        with patch.object(domain, "whois_query", AsyncMock(side_effect=["whois: whois.example.net\n", text])):
            output = await domain.lookup(ctx)
        self.assertEqual(output["fields"]["Method"], "WHOIS fallback")
        self.assertEqual(output["fields"]["Registrar"], ["Example Registrar"])

    async def test_ip_cdn_has_no_origin_claim(self):
        ctx = await self.context(lambda r: response(str(r.url), ""))
        ctx.addresses = AsyncMock(return_value=(["1.1.1.1"], []))
        ctx.rdap_url = AsyncMock(return_value="https://rdap.example.net/ip/1.1.1.1")
        ctx.dns = AsyncMock(return_value=["one.one.one.one"])
        async def json_data(url):
            if "prefix-overview" in url:
                return {"status": "ok", "data": {"asns": [{"asn": 13335, "holder": "Cloudflare"}]}}
            if "ipapi.co" in url:
                return {"country_name": "Australia", "city": "Sydney", "org": "Cloudflare"}
            return {"name": "CLOUDFLARENET"}
        ctx.json = json_data
        output = await ip.lookup(ctx)
        row = output["sections"]["IP Addresses"][0]
        self.assertIn("origin", row["Origin IP"])
        self.assertIn("Cloudflare", row["CDN / Proxy"])

    async def test_failure_isolated_in_full_scan(self):
        ctx = await self.context(lambda r: response(str(r.url), ""))
        from unittest.mock import patch
        with patch.dict(MODULES, {"ip": AsyncMock(side_effect=RuntimeError("fixture")),
                                 "domain": AsyncMock(return_value={"status": "OK"})}):
            values = await asyncio.gather(run_module("ip", ctx), run_module("domain", ctx))
        self.assertEqual([x["status"] for x in values], ["Unavailable", "OK"])


if __name__ == "__main__":
    unittest.main()
