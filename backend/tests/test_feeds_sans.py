"""Tests for fetch_sans_isc entity decoding.

Regression for the SANS ISC RSS feed rendering raw entities on the dashboard
(`&#x5b;Guest Diary&#x5d;`, `&&#x23&#x3b;x26&#x3b;…`). The fixture below is
SYNTHETIC: it reproduces the feed's encoding patterns, not real diary content.
Uses httpx.MockTransport — no network.
"""
import httpx

import feeds

_RSS = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/">
<channel>
  <title>SANS Internet Storm Center, InfoCON: green</title>
  <item>
    <title><![CDATA[&#x5b;Guest Diary&#x5d; Synthetic test entry, (Thu, Dec 3rd)]]></title>
    <link>https://isc.sans.edu/diary/rss/99901</link>
    <pubDate>Thu, 03 Dec 2026 10:00:00 GMT</pubDate>
    <description><![CDATA[ &&#x23&#x3b;x26&#x3b;&#x23&#x3b;x5b&#x3b;Mangled description]]></description>
    <content:encoded><![CDATA[<p>[This is a synthetic diary. We&#39;ve seen &lt;script&gt; probes &ndash; on &#x25;port 22&#x25;.</p>]]></content:encoded>
  </item>
  <item>
    <title>Synthetic Stormcast, (Wed, Dec 2nd)</title>
    <link>https://isc.sans.edu/diary/rss/99902</link>
    <pubDate>Wed, 02 Dec 2026 10:00:00 GMT</pubDate>
    <description><![CDATA[]]></description>
    <content:encoded><![CDATA[]]></content:encoded>
  </item>
  <item>
    <title>Synthetic entry with only a clean description, (Tue, Dec 1st)</title>
    <link>https://isc.sans.edu/diary/rss/99903</link>
    <pubDate>Tue, 01 Dec 2026 10:00:00 GMT</pubDate>
    <description><![CDATA[Clean <b>description</b> &amp; text]]></description>
  </item>
  <item>
    <title>Synthetic entry with only a mangled description, (Mon, Nov 30th)</title>
    <link>https://isc.sans.edu/diary/rss/99904</link>
    <pubDate>Mon, 30 Nov 2026 10:00:00 GMT</pubDate>
    <description><![CDATA[Bachelor&&#x23&#x3b;x26&#x3b;&#x23&#x3b;39&#x3b;s degree]]></description>
  </item>
</channel>
</rss>"""


async def _fetch():
    transport = httpx.MockTransport(lambda req: httpx.Response(200, content=_RSS))
    async with httpx.AsyncClient(transport=transport) as client:
        return await feeds.fetch_sans_isc(client)


async def test_title_entities_decoded():
    items = await _fetch()
    assert items[0]["title"] == "[Guest Diary] Synthetic test entry, (Thu, Dec 3rd)"


async def test_detail_prefers_clean_content_encoded():
    detail = (await _fetch())[0]["detail"]
    assert detail == "[This is a synthetic diary. We've seen <script> probes – on %port 22%."
    assert "&#" not in detail


async def test_empty_item_falls_back_to_infocon():
    assert (await _fetch())[1]["detail"] == "InfoCON: green"


async def test_clean_description_used_when_no_content():
    assert (await _fetch())[2]["detail"] == "Clean description & text"


async def test_mangled_description_dropped_not_shown():
    assert (await _fetch())[3]["detail"] == "InfoCON: green"
