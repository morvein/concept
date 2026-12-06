"""Explicit live smoke check: python tests/live_smoke.py (public requests)."""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from main import MODULES, run_module
from utils import Context, normalize


async def main():
    async with Context(normalize("example.com"), max_pages=2, timeout=12) as ctx:
        outputs = await asyncio.gather(*(run_module(name, ctx) for name in MODULES))
        for name, output in zip(MODULES, outputs):
            print(name, output["status"], "sources:", len(output["sources"]), "issues:", len(output["issues"]))
            print(" fields:", output["fields"])
            for problem in output["issues"][:5]:
                print(" ", problem)
        if not any(output["sources"] for output in outputs):
            raise SystemExit("No live sources were reachable.")
    # A real organization site exercises extraction beyond an empty example page.
    async with Context(normalize("https://www.python.org/about/"), max_pages=3, timeout=12) as ctx:
        output = await run_module("contacts", ctx)
        count = sum(len(rows) for rows in output["sections"].values())
        print("Organization contacts:", output["status"], "pages:", output["fields"].get("Pages Analyzed"), "values:", count)
        for problem in output["issues"][:3]:
            print(" ", problem)


asyncio.run(main())
