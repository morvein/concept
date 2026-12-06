"""Opt-in Chromium integration test; all page requests use in-memory fixtures."""
import os
import unittest
from unittest.mock import AsyncMock

import httpx

from modules.contacts import extract
from utils import Context, normalize


@unittest.skipUnless(os.environ.get("CONCEPT_TEST_BROWSER"), "set CONCEPT_TEST_BROWSER=1 to test installed Chromium")
class DynamicTests(unittest.IsolatedAsyncioTestCase):
    async def test_javascript_contacts_and_network_restrictions(self):
        async with Context(normalize("example.com"), timeout=5) as ctx:
            ctx.delay = 0
            html = '''<div id="app"></div><script>
                fetch('/api/contact').then(r => r.json()).then(data => {
                    document.getElementById('app').innerHTML = '<p>Company contact details: ' + data.email + '</p>';
                });
                fetch('http://127.0.0.1/private').catch(() => {});
                fetch('https://external.example.net/contact').catch(() => {});
                new WebSocket('wss://example.com/socket');
            </script>'''
            initial = httpx.Response(200, text=html, headers={"content-type": "text/html"}, request=httpx.Request("GET", "https://example.com/"))
            ctx.fetch = AsyncMock(return_value=httpx.Response(200, json={"email": "office@example.com"}, request=httpx.Request("GET", "https://example.com/api/contact")))
            rendered, problems = await ctx.rendered(initial)
            self.assertFalse(problems, problems)
            self.assertIn("office@example.com", extract(rendered, "https://example.com/")[0]["Emails"])
            self.assertEqual([call.args[0] for call in ctx.fetch.await_args_list], ["https://example.com/api/contact"])


if __name__ == "__main__":
    unittest.main()
