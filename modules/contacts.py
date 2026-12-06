"""Small, robots-aware crawl of public organizational contact pages."""
import json
import re
from collections import defaultdict
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from utils import Context, LookupFailure, failure_status, issue, result

RELEVANT = re.compile(
    r"contact|about|company|legal|impressum|privacy|terms|organization|organisation|"
    r"kontakt|uber.uns|über.uns|contatti|acerca|nosotros|contato|sobre|a.propos|mentions|"
    r"контакт|о.нас|компани|организац|реквизит|правов|оферт|политик|байланыс|біз.туралы|"
    r"联系|关于|聯絡|اتصل|من.نحن", re.I)
EMAIL = re.compile(r"(?<![\w.+-])[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z]{2,63}\b", re.I)
PHONE = re.compile(r"(?<!\w)(?:\+\d[\d ()\-.]{6,}\d|\(?\d{2,4}\)?[ -]\d{2,4}[ -]\d[\d -]{2,}\d)(?!\w)")
LEGAL = re.compile(r"\b(?:ИНН|КПП|ОГРН(?:ИП)?|БИН|VAT(?:\s*(?:Reg(?:istration)?\.?\s*)?(?:ID|No\.?|number))?|"
                   r"EIN|SIRET|SIREN|HR[AB]|Company\s+(?:number|registration\s+(?:number|no\.?)))\s*[:№#]?\s*(?:[A-Z]{1,3}[ -]?)?\d[\d -]{2,20}\d\b", re.I)
SOCIAL = {"t.me": "Telegram", "telegram.me": "Telegram", "wa.me": "WhatsApp",
          "whatsapp.com": "WhatsApp", "instagram.com": "Instagram", "facebook.com": "Facebook",
          "fb.com": "Facebook", "tiktok.com": "TikTok", "linkedin.com": "LinkedIn",
          "youtube.com": "YouTube", "youtu.be": "YouTube", "x.com": "X / Twitter",
          "twitter.com": "X / Twitter", "vk.com": "VK"}
ORG_TYPES = {"Organization", "Corporation", "LocalBusiness", "Store", "OnlineStore",
             "ProfessionalService", "Restaurant", "Hotel", "NGO", "GovernmentOrganization",
             "EducationalOrganization", "MedicalOrganization", "FinancialService"}


def social_platform(url: str) -> str | None:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    path = unquote(parts.path).strip("/").lower().split("/")
    if len(path) > 1 and re.fullmatch(r"[a-z]{2}(?:-[a-z]{2})?", path[0]):
        path = path[1:]
    if not path or not path[0] or path[0] in {
        "about", "legal", "privacy", "policies", "policy", "terms", "help", "settings",
        "login", "signin", "signup", "intent", "share", "sharer", "sharer.php", "consent",
        "opt-out", "ads", "i", "support", "developers", "business", "safety",
    }:
        return None
    for domain, platform in SOCIAL.items():
        allowed = {domain, "www." + domain, "m." + domain, "mobile." + domain}
        if domain == "whatsapp.com":
            allowed.add("api.whatsapp.com")
        if host in allowed:
            return platform
    return None


def extract(html: str, source: str) -> tuple[dict[str, set[str]], list[str]]:
    soup = BeautifulSoup(html, "html.parser")
    found: dict[str, set[str]] = defaultdict(set)

    def add(kind: str, value):
        if isinstance(value, list):
            for item in value:
                add(kind, item)
            return
        if not isinstance(value, str):
            return
        value = " ".join(value.split()).strip(" ,;")
        if value:
            found[kind].add(value)

    def email(value: str):
        for address in EMAIL.findall(unquote(value)):
            if not address.lower().endswith((".png", ".jpg", ".jpeg", ".webp", ".svg", ".gif")):
                add("Emails", address.lower())

    def phone(value: str):
        # In international notation '(0)' is an optional national trunk prefix.
        value = re.sub(r"^(\+\d{1,3})[ .-]*\(0\)", r"\1", value)
        if 7 <= len(re.sub(r"\D", "", value)) <= 15:
            add("Phones", re.sub(r"[^\d+]", "", value))

    def organizations(node):
        if isinstance(node, list):
            for child in node:
                organizations(child)
        elif isinstance(node, dict):
            kinds = node.get("@type", [])
            kinds = [kinds] if isinstance(kinds, str) else kinds
            kinds = {str(x).rsplit("/", 1)[-1] for x in kinds}
            if "Person" in kinds:
                return
            if kinds & ORG_TYPES:
                add("Organization", node.get("legalName") or node.get("name"))
                points = node.get("contactPoint", [])
                for point in points if isinstance(points, list) else [points]:
                    if isinstance(point, dict):
                        for key, handler in (("email", email), ("telephone", phone)):
                            values = point.get(key, [])
                            for value in values if isinstance(values, list) else [values]:
                                if isinstance(value, str):
                                    handler(value)
                for address in ([node.get("email")] if not isinstance(node.get("email"), list) else node["email"]):
                    if isinstance(address, str):
                        email(address.removeprefix("mailto:"))
                numbers = node.get("telephone", [])
                for number in numbers if isinstance(numbers, list) else [numbers]:
                    if isinstance(number, str):
                        phone(number)
                addresses = node.get("address", [])
                for address in addresses if isinstance(addresses, list) else [addresses]:
                    if isinstance(address, dict):
                        country = address.get("addressCountry", "")
                        if isinstance(country, dict):
                            country = country.get("name", "")
                        add("Addresses", ", ".join(str(x) for x in (
                            address.get("streetAddress"), address.get("addressLocality"),
                            address.get("addressRegion"), address.get("postalCode"), country) if x))
                    else:
                        add("Addresses", address)
                for key in ("taxID", "vatID", "iso6523Code"):
                    if isinstance(node.get(key), str):
                        add("Legal Details", f"{key}: {node[key]}")
                same_as = node.get("sameAs", [])
                for link in same_as if isinstance(same_as, list) else [same_as]:
                    if isinstance(link, str) and social_platform(link):
                        add(social_platform(link), link)
            for key, value in node.items():
                if key != "@context" and isinstance(value, (list, dict)):
                    organizations(value)

    for script in soup.find_all("script", type="application/ld+json"):
        try:
            organizations(json.loads(script.string or script.get_text()))
        except (ValueError, TypeError):
            pass
    # Read public HTML strings as well as visible text; ignore executable code
    # for phone matching to avoid timestamps, asset hashes and analytics IDs.
    for tag in soup(["script", "style", "noscript", "template"]):
        tag.decompose()
    for tag in soup.select('[hidden], [aria-hidden="true"], input'):
        tag.decompose()
    email(str(soup))
    relevant = []
    for anchor in soup.find_all("a", href=True):
        href = anchor["href"].strip()
        if href.lower().startswith("mailto:"):
            email(href[7:].split("?", 1)[0])
        elif href.lower().startswith("tel:"):
            phone(unquote(href[4:].split("?", 1)[0]))
        else:
            link = urljoin(source, href)
            if urlsplit(link).scheme not in {"http", "https"}:
                continue
            platform = social_platform(link)
            if platform and urlsplit(link).path not in ("", "/"):
                # Share buttons are not organizational profiles.
                if not re.search(r"/(?:share|sharer|intent)(?:[/.?]|$)", urlsplit(link).path):
                    add(platform, link)
            if RELEVANT.search(unquote(link) + " " + anchor.get_text(" ", strip=True)):
                relevant.append(link)
    for scope in soup.select('[itemscope][itemtype*="Organization"], [itemscope][itemtype*="LocalBusiness"]'):
        for prop, kind in (("name", "Organization"), ("legalName", "Organization"), ("address", "Addresses"),
                           ("taxID", "Legal Details"), ("vatID", "Legal Details")):
            for tag in scope.select(f'[itemprop="{prop}"]'):
                add(kind, tag.get("content") or tag.get_text(" ", strip=True))
        for tag in scope.select('[itemprop="telephone"]'):
            phone(tag.get("content") or tag.get_text(" ", strip=True))
        for tag in scope.select('[itemprop="email"]'):
            email(tag.get("content") or tag.get_text(" ", strip=True))
    for address in soup.find_all("address"):
        add("Addresses", address.get_text(" ", strip=True))
    text = soup.get_text(" ", strip=True)
    for number in PHONE.findall(LEGAL.sub("", text)):
        # Avoid ISO dates and legal identifiers being treated as telephones.
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", number.strip()):
            phone(number)
    for match in LEGAL.findall(text):
        add("Legal Details", match)
    lines = soup.get_text("\n", strip=True)
    for address in re.findall(r"(?:^|\n)(?:Address|Адрес|Мекенжай|Anschrift)\s*:\s*([^\n]{8,200})", lines, re.I):
        add("Addresses", address)
    for name in re.findall(r"(?:^|\n)(?:Organization|Company|Юридическое\s+лицо|Организация|Компания)\s*:\s*([^\n]{2,150})", lines, re.I):
        add("Organization", name)
    return found, relevant


async def lookup(ctx: Context) -> dict:
    output = result("CONTACT SEARCH", ctx.target.host)
    collected: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    attempted, pages = set(), []
    parts = urlsplit(ctx.target.url)
    home = urlunsplit((parts.scheme, parts.netloc, "/", "", ""))
    queue = [home]
    if ctx.target.url != home:
        queue.append(ctx.target.url)
    while queue and len(attempted) < ctx.max_pages:
        url = queue.pop(0)
        parts = urlsplit(url)
        if not ctx.site_host(parts.hostname or ""):
            continue
        canonical = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
        if canonical in attempted:
            continue
        attempted.add(canonical)
        try:
            response = await ctx.page(canonical)
            html, problems = await ctx.rendered(response)
            output["issues"].extend(problems)
            source = str(response.url)
            if source in pages:
                continue
            pages.append(source)
            found, links = extract(html, source)
            for kind, values in found.items():
                for value in values:
                    collected[kind][value].add(source)
            for link in links:
                if ctx.site_host(urlsplit(link).hostname or ""):
                    queue.append(link)
        except LookupFailure as exc:
            issue(output, canonical, exc)
    for kind in ("Organization", "Emails", "Phones", "Addresses", "Legal Details", *dict.fromkeys(SOCIAL.values())):
        output["sections"][kind] = [
            {"Value": value, "Sources": sorted(sources)}
            for value, sources in sorted(collected[kind].items())]
    output["fields"] = {"Domain": ctx.target.host, "Pages Analyzed": len(pages),
                        "Page Limit": ctx.max_pages, "Scope": "Public pages on the target host; robots.txt respected"}
    output["sources"] = pages
    has_data = any(collected.values())
    output["status"] = ("Partial" if output["issues"] else "OK") if has_data else (
        failure_status(output["issues"]) if output["issues"] else "Not Found")
    return output
