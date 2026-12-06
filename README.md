![CONCEPT — Concept of Truth](assets/concept-banner.png)

# CONCEPT

**CONCEPT** is a command-line OSINT tool developed as part of the **Concept of Truth** project. It collects public information about domains, websites, and their infrastructure.

A compact Python 3.11+ utility with a minimal English terminal interface, a large cyan `CONCEPT` ASCII title, and an `Author : morvein` credit.

## Features

- **IP Lookup:** A/AAAA records, reverse DNS, IP RDAP through IANA Bootstrap, ASN and network ownership from RIPEstat, and approximate country, region, and city from ipapi.co. Known CDNs are identified separately; an edge IP is never presented as the origin server. Hosting providers and proxies are not guessed without evidence.
- **Domain Lookup:** RDAP for the registrable root domain, including registrar, registration dates, domain age, status, nameservers, DNSSEC, and public registrant organization details. WHOIS over TCP/43 is used when RDAP is unavailable, with the server discovered through IANA.
- **Contact Search:** examines the homepage, the supplied URL path, and relevant internal contact, company, and legal pages. Extracts organizational emails, phone numbers, names, addresses, legal identifiers, social profiles, and messenger links. Every contact includes its source page URLs. Supports HTML, mailto/tel links, JSON-LD, and microdata; duplicates are merged.
- **Subdomain Search:** uses crt.sh, public historical urlscan.io results, and website links. Handles wildcard entries, filters candidates by domain boundaries, and checks A/AAAA records. Resolving hosts, historical unresolved names, and DNS errors are listed separately. No subdomain brute force or port scanning.
- **Technology Detection:** identifies 23 technologies across nine categories using headers, HTML, meta tags, script URLs, cookie names, and CNAME records. Every detection includes evidence; versions are shown only when explicitly exposed. Rules are stored in `data/signatures.json`.
- **Full Scan:** runs all five modules asynchronously with shared DNS, HTTP, robots.txt, and rendered HTML caches. An individual source or module failure does not stop the others.

For an input such as `shop.example.co.uk`, IP and HTTP lookups target that hostname, while registration queries use `example.co.uk`. The root domain is determined using the Public Suffix List snapshot bundled with the installed `tldextract` package, without background requests. Internationalized domain names are converted to ASCII. Update the snapshot by upgrading `tldextract` within the version range in `requirements.txt`.

## Installation: Windows PowerShell

Install Python 3.11 or later, then open the project directory:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m playwright install chromium
.\.venv\Scripts\python.exe main.py
```

You do not need to activate the virtual environment or change PowerShell's execution policy.

If Chromium is installed locally in `.runtime/browsers`, select that installation with:

```powershell
$env:PLAYWRIGHT_BROWSERS_PATH = "$PWD\.runtime\browsers"
.\.venv\Scripts\python.exe main.py
```

## Installation: Linux

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m playwright install --with-deps chromium
.venv/bin/python main.py
```

Installing Chromium's system libraries with `--with-deps` may require administrator privileges. Static HTML processing still works without Chromium; if JavaScript rendering is needed, the rendering step reports `Unavailable`.

## Usage

Run without arguments to open the menu:

```text
       ______ ____   _   __ ______ ______ ____  ______
      / ____// __ \ / | / // ____// ____// __ \/_  __/
     / /    / / / //  |/ // /    / __/  / /_/ / / /
    / /___ / /_/ // /|  // /___ / /___ / ____/ / /
    \____/ \____//_/ |_/ \____//_____//_/     /_/

    Author : morvein

    [01] IP Lookup
    [02] Domain Lookup
    [03] Contact Search
    [04] Subdomain Search
    [05] Technology Detection

    [06] Full Scan
    [00] Exit

```

Run a lookup directly (on Linux, replace the interpreter path with `.venv/bin/python`):

```powershell
.\.venv\Scripts\python.exe main.py example.com
.\.venv\Scripts\python.exe main.py https://www.example.com/contact --module contacts
.\.venv\Scripts\python.exe main.py example.com --module domain
.\.venv\Scripts\python.exe main.py example.com --module technologies --no-browser
.\.venv\Scripts\python.exe main.py example.com --max-pages 3 --timeout 15
```

`--module` accepts `ip`, `domain`, `contacts`, `subdomains`, `technologies`, or `full` (default). `--timeout` sets a limit of 1–60 seconds per network operation, rather than a total deadline for Full Scan. `--max-pages` accepts 1–10 and defaults to 10. `--no-browser` disables the JavaScript fallback.

Press Enter after a lookup to return to the menu. Ctrl+C cancels an active scan and returns to the menu; at the main menu, it exits the application. Cancelling a direct invocation returns exit code 130. Exit code 1 means all requested modules were unavailable; finding no data is treated as a normal result. Invalid arguments return exit code 2.

No paid API key is required. If urlscan restricts anonymous searches, you can provide an optional key from your account:

```powershell
$env:URLSCAN_API_KEY = "your-key"
```

```bash
export URLSCAN_API_KEY="your-key"
```

The key is never printed or forwarded to another host during a redirect.

## Limits and result statuses

- Contact crawling is limited to ten page-fetch attempts on the supplied host and its www alias. Pages on other hosts are not crawled. Each page and dynamic resource is checked against robots.txt. Supported directives include User-agent groups, Allow/Disallow, wildcards, longest-rule matching, Crawl-delay, and Request-rate. Crawling stops if robots.txt is unavailable, except for HTTP 404/410 responses. A requested delay above 30 seconds causes the page to be skipped with an explanation.
- Requests to the same origin are spaced at least one second apart, with at most eight concurrent HTTP requests and sixteen concurrent DNS queries. After HTTP 429 or quota exhaustion, no further requests are sent to that origin during the current analysis. There are no automatic retries, CAPTCHA bypasses, or account logins.
- Playwright starts only when HTML contains little visible text and includes scripts. Browser network requests are intercepted and handled by the same protected HTTPX client: GET requests to the target website only, with a maximum of 40 resources per page. Images, fonts, media, WebSockets, service workers, and third-party resources are blocked. Applications relying on external APIs or complex rendering may therefore produce incomplete results.
- Private, local, link-local, CGNAT, multicast, documentation, and other non-public addresses are blocked, including IPv6 and transition addresses. Connections are rejected if DNS returns a mix of public and non-public addresses, or if an address family cannot be validated. HTTP connects to the validated IP while preserving TLS SNI, certificate verification, and the Host header. Redirects are validated again; environment proxies are disabled. WHOIS also connects only to validated public IP addresses.
- Limits: 8 MiB per decompressed HTTP response, 512 KiB for robots.txt and WHOIS, five HTTP redirects, 1,000 subdomain candidates, and five urlscan pages of 100 records each. Reaching a limit produces an explicit notice about incomplete results. These sources do not guarantee a complete subdomain inventory.
- `Not Found`: a successful lookup with no data. `Unavailable`: an error, blocked request, or unsupported response. `Redacted`: registration data was explicitly withheld. `Timeout`: a request exceeded its time limit. `Rate Limited`: the source imposed a quota. `API Key Required`: the source requires a key. `OK` and `Partial` describe the overall module result. Individual source failures are listed separately.
- Website owners can change headers and signatures. Missing evidence does not prove the absence of a technology, CDN, or proxy. Geolocation is approximate, and an IP network owner is not necessarily the website's hosting provider. Only public organizational contacts are extracted; hidden elements and Person-type JSON-LD are excluded from contact sources.

## Data sources and documentation

Response formats and usage limits were reviewed on December 6, 2026. Requests are sent directly to these services:

| Source | Format and usage | Limits |
| --- | --- | --- |
| [IANA Bootstrap](https://www.iana.org/assignments/rdap-dns/rdap-dns.xhtml), [JSON registries](https://data.iana.org/rdap/), [RFC 9224](https://www.rfc-editor.org/rfc/rfc9224.html) | `services: [[keys, urls]]`; `dns.json`, `ipv4.json`, `ipv6.json`; longest-prefix matching for IP addresses | Cached for the duration of an analysis |
| [RDAP, RFC 9083](https://www.rfc-editor.org/rfc/rfc9083.html) | `domain/{domain}`, `ip/{address}`; events, entities/vCard, nameservers, secureDNS | Registry-specific quotas; HTTP 429 is reported separately |
| [WHOIS, RFC 3912](https://www.rfc-editor.org/rfc/rfc3912.html) | TCP/43, CRLF; TLD server discovered through `whois.iana.org` | Free-form text; field parsing depends on the registry format; your network provider may block the port |
| [DNS / dnspython](https://dnspython.readthedocs.io/en/stable/async-resolver-class.html) | System DNS resolver, A/AAAA/PTR/CNAME | NXDOMAIN and NoAnswer are distinguished from timeouts and errors |
| [RIPEstat](https://stat.ripe.net/docs/data-api/ripestat-data-api), [prefix-overview](https://stat.ripe.net/docs/data-api/api-endpoints/prefix-overview.html) | `https://stat.ripe.net/data/prefix-overview/data.json?resource=IP`; `data.asns[].asn/holder` | Up to 8 concurrent requests; registration is requested for regular usage above 1,000 requests per day |
| [ipapi.co](https://ipapi.co/api/) | `https://ipapi.co/{IP}/json/`; country_name, region, city, asn, org | Free access is subject to provider limits; HTTP 429 and JSON errors are handled |
| [crt.sh](https://crt.sh/), [operator repository](https://github.com/crtsh/certwatch_db), [JSON discussion](https://github.com/crtsh/certwatch_db/issues/38) | `https://crt.sh/?q=%25.example.com&output=json`; an array with multiline `name_value` fields | Public JSON interface without a formal SLA or published stable quota. One request per analysis; HTTP 502 is not treated as an empty result |
| [urlscan Search](https://docs.urlscan.io/apis/urlscan-openapi/search/searchdatasource), [fields](https://docs.urlscan.io/pages/search-api-reference), [rate limits](https://docs.urlscan.io/pages/api-rate-limits) | GET `/api/v1/search/`, `q=page.domain:example.com`, results, page.domain, task.url, sort/search_after | Access-specific quotas; X-Rate-Limit headers and HTTP 429 are respected. Anonymous search history may be restricted. No new scans are submitted |
| [Public website content](https://www.rfc-editor.org/rfc/rfc9309.html) | HTTPX + BeautifulSoup4; Playwright only when needed | robots.txt, bounded crawling, no third-party contact crawling or protection bypasses |

IPinfo, ICANN Lookup, Wappalyzer, crt.sh, and Sherlock informed the output structure and minimal terminal interface. CONCEPT is an independent utility and does not require their paid APIs.

## Project structure

```text
main.py                   # Menu, direct invocation, Full Scan, output
utils.py                  # Target, PSL, guarded HTTP/DNS, robots, cache, Playwright
modules/ip.py
modules/domain.py
modules/contacts.py
modules/subdomains.py
modules/technologies.py
data/signatures.json      # Extensible technology signatures
requirements.txt
LICENSE                   # MIT license
assets/concept-banner.png # Project banner
tests/test_core.py        # Isolated tests with fixtures
tests/test_dynamic.py     # Real Chromium with fixture content
tests/live_smoke.py       # Explicit live checks of public sources
tests/live_suite.py       # Extended live checks without mocks
```

Each module exposes `async lookup(ctx)` and returns a dictionary containing `title`, `target`, `status`, `fields`, `sections`, `sources`, and `issues`. Modules can run independently inside `async with Context(normalize(value)) as ctx`. The context is kept in memory only for the duration of an analysis.

To add a signature, insert a JSON object with `name`, `category`, and `rules`. Each rule defines a `source` (`html`, `script`, `header`, `meta`, `cookie`, or `dns`) and a regular-expression `pattern`. Header and meta rules also specify a `key`. Use `version_group` to identify a capture group containing an explicit version. A single match is sufficient; its matching fragment is shown as evidence. Cookie evidence includes only the cookie name, never a session value.

## Testing

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py" -v
$env:CONCEPT_TEST_BROWSER = "1"
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_dynamic.py" -v
.\.venv\Scripts\python.exe tests/live_smoke.py
.\.venv\Scripts\python.exe tests/live_suite.py
```

```bash
.venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v
CONCEPT_TEST_BROWSER=1 .venv/bin/python -m unittest discover -s tests -p 'test_dynamic.py' -v
.venv/bin/python tests/live_smoke.py
.venv/bin/python tests/live_suite.py
```

The regular tests do not require network access. The dynamic test uses an installed Chromium browser with in-memory HTML/JSON fixtures; it sends no real requests to the fixture URLs. `live_smoke.py` performs a real Full Scan of `example.com` with a two-page contact limit, followed by a three-page contact search on `www.python.org`. External service errors are reported explicitly. Tested on Windows with Python 3.12; the Linux instructions have not been executed in this environment.

`live_suite.py` runs extended checks using real requests: IP/DNS/RDAP/WHOIS, IDNs, organizational contacts, technology detection on several websites, Chromium on a JavaScript page, subdomains, Full Scan, shared caching, HTTP statuses, timeouts, robots.txt, private-address and redirect protection, and interactive CLI operation. Responses are not mocked. Test cases run sequentially using the utility's normal request limits. Evidence is saved to `.runtime/live-results.json`. `PASS` means the assertions passed; `EXTERNAL` means a source or network restriction prevented verification and does not count as a pass; `FAIL` means an assertion failed or an unexpected error occurred. Dynamic checks require an installed Chromium browser; this test script automatically detects a local installation in `.runtime/browsers`.

See the latest results, fixes, and limitations in [the live test report (Russian)](tests/LIVE_TEST_RESULTS.md). Rerun selected cases without querying unrelated sources: `python tests/live_suite.py --only "WHOIS" "Contacts:"`. Previous attempts remain in the final JSON report's history.

## License

This project is distributed under the [MIT License](LICENSE).

Author: **morvein** · Project: **Concept of Truth**.
