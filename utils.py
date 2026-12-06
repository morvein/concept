"""Shared, bounded network access and analysis context (no persistent data)."""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx
import tldextract
from bs4 import BeautifulSoup

USER_AGENT = "ConceptOSINT/1.0"
MAX_BODY = 8 * 1024 * 1024
# Use the installed PSL snapshot: no unguarded requests or writes by tldextract.
PSL = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


class LookupFailure(Exception):
    def __init__(self, status: str, detail: str):
        self.status, self.detail = status, detail
        super().__init__(detail)


def hostname(value: str) -> str:
    try:
        host = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid international domain name.") from exc
    if len(host) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)
        for x in host.split(".")
    ):
        raise ValueError("Invalid hostname.")
    return host


@dataclass(frozen=True)
class Target:
    host: str
    root: str
    url: str


def normalize(value: str) -> Target:
    value = value.strip()
    if not value or re.search(r"[\s\x00-\x1f\x7f\\]", value):
        raise ValueError("Enter a domain or an HTTP(S) URL without spaces.")
    try:
        parts = urlsplit(value if "://" in value else "https://" + value)
        if parts.scheme not in {"http", "https"} or parts.username is not None or parts.password is not None:
            raise ValueError("Only public HTTP(S) URLs without credentials are supported.")
        if parts.port not in (None, 80, 443):
            raise ValueError("Only HTTP and HTTPS default ports are supported.")
        host = hostname(parts.hostname or "")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("Enter a domain name rather than an IP literal.")
        extracted = PSL(host)
        if not extracted.suffix or not extracted.domain:
            raise ValueError("A registrable public domain is required.")
        root = extracted.top_domain_under_public_suffix
        netloc = host + (f":{parts.port}" if parts.port else "")
        return Target(host, root, urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, "")))
    except (ValueError, UnicodeError) as exc:
        raise ValueError(str(exc)) from exc


def public_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
        if address.version == 6 and (address.ipv4_mapped or address.sixtofour or address.teredo):
            return False
        # Exclude special translation ranges, including locally translated IPv4.
        if address.version == 6 and any(address in ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48")):
            return False
        return address.is_global and not (address.is_multicast or address.is_reserved)
    except ValueError:
        return False


def clean(value: Any) -> str:
    """Never let remote text inject terminal controls or Rich markup."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(value)).strip()


def result(title: str, target: str) -> dict:
    return {"title": title, "target": target, "status": "OK", "fields": {},
            "sections": {}, "sources": [], "issues": []}


def issue(output: dict, source: str, exc: LookupFailure) -> None:
    output["issues"].append({"source": source, "status": exc.status, "detail": exc.detail})


def failure_status(issues: list[dict], default: str = "Unavailable") -> str:
    for status in ("Rate Limited", "Timeout", "API Key Required", "Unavailable", "Not Found"):
        if any(x["status"] == status for x in issues):
            return status
    return default


def walk_entities(data: dict):
    for entity in data.get("entities", []):
        yield entity
        yield from walk_entities(entity)


def vcard(entity: dict, field: str) -> list[str]:
    card = entity.get("vcardArray", [])
    if not isinstance(card, list) or len(card) < 2:
        return []
    return [str(row[3]) for row in card[1] if isinstance(row, list) and len(row) > 3
            and row[0] == field and isinstance(row[3], str) and row[3].strip()]


class Robots:
    """REP groups, longest matching rules, wildcards and Allow tie-breaking."""
    def __init__(self, text: str):
        groups, agents, directives = [], [], []
        for line in text.splitlines():
            key, separator, value = line.partition("#")[0].partition(":")
            if not separator:
                continue
            key, value = key.strip().lower(), value.strip()
            if key == "user-agent":
                if directives:
                    groups.append((agents, directives))
                    agents, directives = [], []
                agents.append(value.lower())
            elif agents and key in {"allow", "disallow", "crawl-delay", "request-rate"}:
                directives.append((key, value))
        if agents:
            groups.append((agents, directives))
        token = USER_AGENT.split("/", 1)[0].lower()
        matches = [(max((len(a) if a != "*" else 0 for a in agents if a == "*" or a in token), default=-1), rules)
                   for agents, rules in groups]
        best = max((score for score, _ in matches), default=-1)
        self.rules = [rule for score, rules in matches if score == best and score >= 0 for rule in rules]

    @staticmethod
    def encoded(value: str) -> str:
        # RFC 9309: normalize percent-encoded unreserved octets, retain others.
        value = quote(value, safe="/%?=&:;,+!$()*-._~@")
        def octet(match):
            char = chr(int(match.group()[1:], 16))
            return char if re.fullmatch(r"[a-zA-Z0-9._~-]", char) else match.group().upper()
        return re.sub(r"%[0-9a-fA-F]{2}", octet, value)

    def permits(self, url: str) -> bool:
        parts = urlsplit(url)
        path = self.encoded((parts.path or "/") + ("?" + parts.query if parts.query else ""))
        matches = []
        for key, value in self.rules:
            if key not in {"allow", "disallow"} or not value:
                continue
            encoded = self.encoded(value)
            anchored = encoded.endswith("$")
            pattern = encoded[:-1] if anchored else encoded
            expression = "^" + re.escape(pattern).replace(r"\*", ".*") + ("$" if anchored else "")
            if re.search(expression, path):
                matches.append((len(pattern.replace("*", "")), key == "allow"))
        return max(matches)[1] if matches else True

    def delay(self) -> float:
        delay = 0.0
        for key, value in self.rules:
            try:
                if key == "crawl-delay":
                    delay = max(delay, float(value))
                elif key == "request-rate":
                    count, seconds = value.split("/", 1)
                    delay = max(delay, float(seconds) / float(count))
            except (ValueError, ZeroDivisionError):
                pass
        return delay


class PinnedTransport(httpx.AsyncBaseTransport):
    """Connect to the validated IP, retaining TLS SNI and original Host.

    Separate pools per hostname avoid TLS connections being reused for a
    different hostname sharing an IP. Environment proxies are never used.
    """
    def __init__(self, context: "Context"):
        self.context = context
        self.pools: dict[tuple, httpx.AsyncHTTPTransport] = {}

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        addresses = await self.context.safe_addresses(host)
        key = (host, request.url.port, request.url.scheme)
        if key not in self.pools:
            self.pools[key] = httpx.AsyncHTTPTransport(trust_env=False, retries=0)
        extensions = dict(request.extensions, sni_hostname=host)
        headers = request.headers.copy()
        headers["Host"] = request.url.netloc.decode("ascii")
        last_error = None
        for address in addresses:
            pinned = httpx.Request(request.method, request.url.copy_with(host=address),
                                   headers=headers, stream=request.stream, extensions=extensions)
            try:
                return await self.pools[key].handle_async_request(pinned)
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                last_error = exc
        raise last_error or LookupFailure("Unavailable", "No public address available.")

    async def aclose(self):
        await asyncio.gather(*(pool.aclose() for pool in self.pools.values()))


class Context:
    def __init__(self, target: Target, *, timeout: float = 12, delay: float = 1,
                 max_pages: int = 10, dynamic: bool = True):
        self.target, self.timeout = target, timeout
        self.delay, self.max_pages, self.dynamic = max(1, delay), min(10, max(1, max_pages)), dynamic
        self.resolver = dns.asyncresolver.Resolver()
        self.resolver.lifetime = min(timeout, 6)
        self.tasks: dict[Any, asyncio.Task] = {}
        self.locks: dict[str, asyncio.Lock] = {}
        self.next_request: dict[str, float] = {}
        self.cooldowns: set[str] = set()
        self.semaphore = asyncio.Semaphore(8)
        self.dns_semaphore = asyncio.Semaphore(16)
        self.http = httpx.AsyncClient(transport=PinnedTransport(self), timeout=timeout,
                                      follow_redirects=False, trust_env=False,
                                      headers={"User-Agent": USER_AGENT})
        self.browser = self.playwright = None
        self.browser_lock = asyncio.Lock()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        # Cancel shared in-flight work before closing pools on Ctrl+C.
        pending = [t for t in self.tasks.values() if not t.done()]
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        if self.browser:
            await self.browser.close()
        if self.playwright:
            await self.playwright.stop()
        await self.http.aclose()

    async def cached(self, key: Any, factory: Callable[[], Awaitable]):
        if key not in self.tasks:
            self.tasks[key] = asyncio.create_task(factory())
        return await asyncio.shield(self.tasks[key])

    async def dns(self, host: str, kind: str) -> list[str]:
        async def query():
            try:
                async with self.dns_semaphore:
                    answer = await self.resolver.resolve(host, kind, search=False)
                return sorted({str(row).rstrip(".") for row in answer})
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return []
            except dns.exception.Timeout as exc:
                raise LookupFailure("Timeout", f"DNS {kind}: {host}") from exc
            except dns.exception.DNSException as exc:
                raise LookupFailure("Unavailable", f"DNS {kind}: {host}: {exc}") from exc
        return await self.cached(("dns", host.lower(), kind), query)

    async def addresses(self, host: str) -> tuple[list[str], list[dict]]:
        values = await asyncio.gather(self.dns(host, "A"), self.dns(host, "AAAA"), return_exceptions=True)
        addresses, problems = [], []
        for kind, value in zip(("A", "AAAA"), values):
            if isinstance(value, LookupFailure):
                problems.append({"source": f"DNS {kind}", "status": value.status, "detail": value.detail})
            elif isinstance(value, Exception):
                raise value
            else:
                addresses.extend(value)
        return addresses, problems

    async def safe_addresses(self, host: str) -> list[str]:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            host = hostname(host)
            if host.endswith((".localhost", ".local", ".internal", ".home.arpa")) or "." not in host:
                raise LookupFailure("Unavailable", "Local or service hostname blocked.")
            values, problems = await self.addresses(host)
            # Fail closed if one address family could not be validated.
            if problems:
                raise LookupFailure(failure_status(problems), f"Cannot validate all DNS addresses of {host}.")
        else:
            values = [host]
        if not values:
            raise LookupFailure("Not Found", f"No DNS addresses for {host}.")
        if not all(public_ip(x) for x in values):
            raise LookupFailure("Unavailable", f"Private, local or special-use address blocked: {host}.")
        return values

    def checked_url(self, url: str) -> httpx.URL:
        try:
            parts = urlsplit(url)
            if (parts.scheme not in {"https", "http"} or not parts.hostname or parts.username is not None
                    or parts.password is not None or parts.port not in (None, 80, 443)
                    or re.search(r"[\x00-\x20\x7f\\]", url)):
                raise ValueError("Unsupported URL, credentials or port.")
            return httpx.URL(url)
        except (ValueError, httpx.InvalidURL) as exc:
            raise LookupFailure("Unavailable", "Unsafe or invalid URL blocked.") from exc

    async def fetch(self, url: str, *, headers: dict | None = None, follow: bool = True,
                    site: bool = False, robots: bool = False) -> httpx.Response:
        headers = headers or {}
        key = ("http", str(url), tuple(sorted(headers.items())), follow, site, robots)
        async def request():
            current = str(url)
            active_headers = dict(headers)
            for _ in range(6):
                parsed = self.checked_url(current)
                if site and not self.site_host(parsed.host):
                    raise LookupFailure("Unavailable", "Redirect outside the target website blocked.")
                if robots:
                    await self.allowed(current)
                # Validate before waiting and pin again at the transport boundary.
                await self.safe_addresses(parsed.host)
                origin = str(parsed.copy_with(path="/", query=None, fragment=None))
                lock = self.locks.setdefault(origin, asyncio.Lock())
                async with lock:
                    if origin in self.cooldowns:
                        raise LookupFailure("Rate Limited", f"Further requests stopped for {origin}.")
                    await asyncio.sleep(max(0, self.next_request.get(origin, 0) - time.monotonic()))
                    try:
                        async with self.semaphore, asyncio.timeout(self.timeout):
                            async with self.http.stream("GET", current, headers=active_headers) as response:
                                chunks, length = [], 0
                                async for chunk in response.aiter_bytes():
                                    length += len(chunk)
                                    if length > MAX_BODY:
                                        raise LookupFailure("Unavailable", "Response exceeds 8 MiB; not parsed as complete data.")
                                    chunks.append(chunk)
                                # Stream was already decompressed: do not decode twice.
                                response_headers = response.headers.copy()
                                for name in ("content-encoding", "transfer-encoding", "content-length"):
                                    response_headers.pop(name, None)
                                loaded = httpx.Response(response.status_code, headers=response_headers,
                                                        content=b"".join(chunks), request=response.request)
                    except (httpx.TimeoutException, TimeoutError) as exc:
                        raise LookupFailure("Timeout", current) from exc
                    except httpx.HTTPError as exc:
                        raise LookupFailure("Unavailable", f"{current}: {type(exc).__name__}") from exc
                    finally:
                        self.next_request[origin] = time.monotonic() + self.delay
                    if loaded.status_code == 429 or loaded.headers.get("x-rate-limit-remaining") == "0":
                        self.cooldowns.add(origin)
                if follow and loaded.status_code in (301, 302, 303, 307, 308) and loaded.headers.get("location"):
                    redirected = urljoin(current, loaded.headers["location"])
                    if urlsplit(redirected).netloc != urlsplit(current).netloc:
                        active_headers = {}  # Never forward an API key to a different host.
                    current = redirected
                    continue
                return loaded
            raise LookupFailure("Unavailable", "Too many HTTP redirects.")
        return await self.cached(key, request)

    @staticmethod
    def require_ok(response: httpx.Response):
        code = response.status_code
        if code == 429:
            raise LookupFailure("Rate Limited", f"HTTP 429; Retry-After: {response.headers.get('retry-after', 'unspecified')}")
        if code == 404:
            raise LookupFailure("Not Found", f"HTTP 404: {response.url}")
        if code in (401, 402):
            raise LookupFailure("API Key Required", f"HTTP {code}: {response.url}")
        if not 200 <= code < 300:
            raise LookupFailure("Unavailable", f"HTTP {code}: {response.url}")

    async def json(self, url: str, headers: dict | None = None):
        response = await self.fetch(url, headers=headers)
        self.require_ok(response)
        try:
            return response.json()
        except (ValueError, UnicodeError) as exc:
            raise LookupFailure("Unavailable", f"Invalid JSON from {response.url}") from exc

    def site_host(self, host: str) -> bool:
        # Only the exact input host and its www canonical alias are crawlable.
        base = self.target.host.removeprefix("www.")
        return host.lower().rstrip(".") in {base, "www." + base}

    async def allowed(self, url: str):
        parts = urlsplit(url)
        origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        async def load():
            response = await self.fetch(origin + "/robots.txt")
            if response.status_code in (404, 410):
                return None
            self.require_ok(response)
            if "<html" in response.text[:200].lower():
                raise LookupFailure("Unavailable", "robots.txt returned HTML; crawling stopped.")
            if len(response.content) > 512 * 1024:
                raise LookupFailure("Unavailable", "robots.txt exceeds the 512 KiB parsing limit.")
            return Robots(response.text)
        parser = await self.cached(("robots", origin), load)
        if parser and not parser.permits(url):
            raise LookupFailure("Unavailable", f"Disallowed by robots.txt: {url}")
        if parser:
            delay = parser.delay()
            # Long publisher delays should be reported, not hang the menu.
            if delay > 30:
                raise LookupFailure("Unavailable", f"robots.txt requests a {delay:g}s delay; page skipped.")
            self.delay = max(self.delay, delay)

    async def page(self, url: str | None = None) -> httpx.Response:
        response = await self.fetch(url or self.target.url, site=True, robots=True)
        self.require_ok(response)
        if not any(x in response.headers.get("content-type", "text/html") for x in ("html", "xhtml")):
            raise LookupFailure("Unavailable", "The page is not HTML.")
        return response

    async def home(self) -> httpx.Response:
        parts = urlsplit(self.target.url)
        return await self.page(urlunsplit((parts.scheme, parts.netloc, "/", "", "")))

    async def rdap_url(self, resource: str, kind: str) -> str:
        registry = "dns" if kind == "domain" else "ipv" + str(ipaddress.ip_address(resource).version)
        data = await self.json(f"https://data.iana.org/rdap/{registry}.json")
        matches = []
        for keys, urls in data.get("services", []):
            for key in keys:
                if kind == "domain":
                    matched = resource == key or resource.endswith("." + key)
                    priority = len(key)
                else:
                    network = ipaddress.ip_network(key)
                    matched = ipaddress.ip_address(resource) in network
                    priority = network.prefixlen
                if matched:
                    matches.append((priority, urls))
        if not matches:
            raise LookupFailure("Unavailable", f"No IANA RDAP service for {resource}.")
        urls = max(matches, key=lambda x: x[0])[1]
        secure = [u for u in urls if u.startswith("https://")]
        if not secure:
            raise LookupFailure("Unavailable", "No HTTPS RDAP service advertised by IANA.")
        return secure[0].rstrip("/") + "/" + kind + "/" + resource

    async def rendered(self, response: httpx.Response) -> tuple[str, list[dict]]:
        async def render():
            soup = BeautifulSoup(response.text, "html.parser")
            for tag in soup(["script", "style", "noscript"]):
                tag.decompose()
            if re.search(r"verify you are human|just a moment|access denied|complete the captcha", soup.get_text(" "), re.I):
                return response.text, [{"source": str(response.url), "status": "Unavailable", "detail": "Challenge page; no bypass attempted."}]
            if not self.dynamic or len(soup.get_text(" ", strip=True)) > 180 or "<script" not in response.text.lower():
                return response.text, []
            try:
                async with self.browser_lock:
                    if not self.browser:
                        from playwright.async_api import async_playwright
                        self.playwright = await async_playwright().start()
                        self.browser = await self.playwright.chromium.launch(headless=True,
                            args=["--disable-background-networking", "--disable-quic", "--dns-prefetch-disable", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"])
                session = await self.browser.new_context(service_workers="block", accept_downloads=False,
                                                         user_agent=USER_AGENT)
                await session.add_init_script("Object.defineProperty(window, 'RTCPeerConnection', {value: undefined}); Object.defineProperty(window, 'webkitRTCPeerConnection', {value: undefined});")
                errors, budget = [], 0
                async def route_request(route):
                    nonlocal budget
                    request = route.request
                    try:
                        parts = urlsplit(request.url)
                        if (request.method != "GET" or not self.site_host(parts.hostname or "")
                                or request.resource_type in {"image", "media", "font"}
                                or (request.is_navigation_request() and request.url != str(response.url))
                                or budget >= 40):
                            await route.abort()
                            return
                        budget += 1
                        fetched = response if request.url == str(response.url) else await self.fetch(request.url, follow=False, site=True, robots=True)
                        if fetched.status_code not in (301, 302, 303, 307, 308):
                            self.require_ok(fetched)
                        await route.fulfill(status=fetched.status_code, headers=dict(fetched.headers), body=fetched.content)
                    except LookupFailure as exc:
                        errors.append({"source": request.url, "status": exc.status, "detail": exc.detail})
                        await route.abort()
                try:
                    await session.route("**/*", route_request)
                    await session.route_web_socket("**/*", lambda ws: ws.close())
                    page = await session.new_page()
                    await page.goto(str(response.url), wait_until="domcontentloaded", timeout=self.timeout * 1000)
                    try:
                        await page.wait_for_load_state("networkidle", timeout=self.timeout * 1000)
                        await page.wait_for_function("document.body && document.body.innerText.trim().length > 20", timeout=min(3000, self.timeout * 1000))
                    except Exception as exc:
                        if "Timeout" not in type(exc).__name__:
                            raise
                        errors.append({"source": str(response.url), "status": "Timeout", "detail": "Dynamic content did not settle; returning available HTML."})
                    html = await page.content()
                    if len(html.encode()) > MAX_BODY:
                        raise LookupFailure("Unavailable", "Rendered HTML exceeds 8 MiB.")
                    if budget >= 40:
                        errors.append({"source": str(response.url), "status": "Unavailable", "detail": "Dynamic resource limit reached (40)."})
                    return html, errors
                finally:
                    await session.close()
            except (ImportError, LookupFailure) as exc:
                return response.text, [{"source": str(response.url), "status": getattr(exc, "status", "Unavailable"), "detail": str(exc)}]
            except Exception as exc:
                # Browser binaries may not be installed. Keep the static result.
                return response.text, [{"source": str(response.url), "status": "Timeout" if "Timeout" in type(exc).__name__ else "Unavailable",
                                        "detail": f"Dynamic rendering: {type(exc).__name__}. Install Chromium with: python -m playwright install chromium"}]
        return await self.cached(("render", str(response.url)), render)
