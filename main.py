"""CONCEPT: minimal public-domain intelligence, directly in the terminal."""
import argparse
import asyncio
import sys

from rich.console import Console
from rich.table import Table
from rich.text import Text

from modules import contacts, domain, ip, subdomains, technologies
from utils import Context, LookupFailure, clean, issue, normalize, result

CONSOLE = Console(highlight=False)
MODULES = {"ip": ip.lookup, "domain": domain.lookup, "contacts": contacts.lookup,
           "subdomains": subdomains.lookup, "technologies": technologies.lookup}
MENU = [("01", "IP Lookup", "ip"), ("02", "Domain Lookup", "domain"),
        ("03", "Contact Search", "contacts"), ("04", "Subdomain Search", "subdomains"),
        ("05", "Technology Detection", "technologies"), ("06", "Full Scan", "full")]
BANNER = r"""
       ______ ____   _   __ ______ ______ ____  ______
      / ____// __ \ / | / // ____// ____// __ \/_  __/
     / /    / / / //  |/ // /    / __/  / /_/ / / /
    / /___ / /_/ // /|  // /___ / /___ / ____/ / /
    \____/ \____//_/ |_/ \____//_____//_/     /_/
"""


def draw_menu():
    if CONSOLE.is_terminal:
        CONSOLE.clear()
    CONSOLE.print()
    for line in BANNER.strip("\n").splitlines():
        CONSOLE.print(Text(line, style="#69b7c9"), no_wrap=True, overflow="crop")
    CONSOLE.print()
    CONSOLE.print(Text("    Author : ", style="grey58") + Text("morvein", style="#d66b6b"))
    CONSOLE.print()
    for number, label, _ in MENU:
        if number == "06":
            CONSOLE.print()
        CONSOLE.print(Text(f"    [{number}] ", style="#69b7c9") + Text(label, style="white"))
    CONSOLE.print(Text("    [00] ", style="grey58") + Text("Exit", style="grey70"))
    CONSOLE.print()


def string(value) -> str:
    if isinstance(value, list):
        return ", ".join(clean(x) for x in value) or "Not Found"
    return clean(value) if value is not None and value != "" else "Not Found"


def fields(values: dict, indent: str = ""):
    for key, value in values.items():
        CONSOLE.print(Text(f"{indent}{clean(key):<20}: ", style="grey70") + Text(string(value), style="white"))


def display(output: dict):
    CONSOLE.print(Text(f"\n[ {output['title']} ]", style="bold cyan"))
    fields({"Target": output["target"], "Result": output["status"], **output["fields"]})
    for title, rows in output["sections"].items():
        CONSOLE.print(Text(f"\n{title}:", style="white"))
        if not rows:
            CONSOLE.print("    Not Found", style="grey50")
        elif title in {"Resolved", "Historical / Unresolved", "DNS Unavailable"}:
            table = Table(box=None, show_edge=False, padding=(0, 2), header_style="grey70")
            for key in rows[0]:
                table.add_column(key, overflow="fold")
            for row in rows:
                table.add_row(*(Text(string(v)) for v in row.values()))
            CONSOLE.print(table)
        else:
            for row in rows:
                fields(row, "    ")
                if len(rows) > 1:
                    CONSOLE.print()
    if output["issues"]:
        CONSOLE.print("\nSource Status:", style="grey70")
        for problem in output["issues"]:
            CONSOLE.print(Text(f"    {clean(problem['status'])}: {clean(problem['source'])} — {clean(problem['detail'])}", style="grey70"))
    if output["sources"]:
        CONSOLE.print("\nSources:", style="grey70")
        for source in dict.fromkeys(output["sources"]):
            CONSOLE.print(Text("    " + clean(source), style="grey50"))
    CONSOLE.print()


async def run_module(name: str, ctx: Context) -> dict:
    try:
        return await MODULES[name](ctx)
    except Exception as exc:
        # One malformed/unavailable provider must not take down Full Scan.
        output = result(name.upper() + " LOOKUP", ctx.target.host)
        output["status"] = exc.status if isinstance(exc, LookupFailure) else "Unavailable"
        issue(output, name, exc if isinstance(exc, LookupFailure) else LookupFailure("Unavailable", f"{type(exc).__name__}: {exc}"))
        return output


async def analyze(target, mode: str, args) -> list[dict]:
    async with Context(target, timeout=args.timeout, max_pages=args.max_pages, dynamic=not args.no_browser) as ctx:
        names = list(MODULES) if mode == "full" else [mode]
        return await asyncio.gather(*(run_module(name, ctx) for name in names))


def menu(args) -> int:
    while True:
        scanning = False
        try:
            draw_menu()
            choice = CONSOLE.input(Text("    concept > ", style="#69b7c9")).strip().zfill(2)
            if choice == "00":
                return 0
            selected = next((mode for number, _, mode in MENU if number == choice), None)
            if not selected:
                CONSOLE.print("    Invalid selection.", style="grey70")
                continue
            value = CONSOLE.input("    Domain / URL (Enter to return) > ").strip()
            if not value:
                continue
            target = normalize(value)
            scanning = True
            with CONSOLE.status("    Querying public sources...", spinner="line", spinner_style="cyan"):
                outputs = asyncio.run(analyze(target, selected, args))
            for output in outputs:
                display(output)
            CONSOLE.input("    Press Enter to return to the menu...")
        except ValueError as exc:
            CONSOLE.print(Text("    " + clean(exc), style="grey70"))
        except KeyboardInterrupt:
            if not scanning:
                CONSOLE.print("\n    Goodbye.\n", style="grey70")
                return 130
            CONSOLE.print("\n    Cancelled. Returning to menu.\n", style="grey70")
        except EOFError:
            return 0


def positive(value: str) -> float:
    number = float(value)
    if not 1 <= number <= 60:
        raise argparse.ArgumentTypeError("use a value between 1 and 60 seconds")
    return number


def main() -> int:
    parser = argparse.ArgumentParser(description="CONCEPT — compact public-domain OSINT")
    parser.add_argument("target", nargs="?", help="domain, subdomain or HTTP(S) URL; omit for menu")
    parser.add_argument("--module", choices=[*MODULES, "full"], default="full")
    parser.add_argument("--timeout", type=positive, default=12, help="request timeout in seconds (1–60)")
    parser.add_argument("--max-pages", type=int, choices=range(1, 11), default=10, metavar="1..10")
    parser.add_argument("--no-browser", action="store_true", help="disable the automatic JavaScript fallback")
    args = parser.parse_args()
    if not args.target:
        return menu(args)
    try:
        target = normalize(args.target)
        outputs = asyncio.run(analyze(target, args.module, args))
        for output in outputs:
            display(output)
        return 1 if all(x["status"] not in {"OK", "Partial", "Not Found"} for x in outputs) else 0
    except ValueError as exc:
        parser.error(str(exc))
    except KeyboardInterrupt:
        CONSOLE.print("\nCancelled.", style="grey70")
        return 130
    return 1


if __name__ == "__main__":
    sys.exit(main())
