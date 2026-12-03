# CLAUDE.md

This file gives Claude Code context on the project so it doesn't have to
re-derive architecture decisions on every session.

## What this is

A self-hosted, single-container personal dashboard that pulls live data from
14 public threat intelligence feeds (CISA KEV, NVD, abuse.ch, UK NCSC,
DShield, and others — see the `FEEDS` registry in `backend/feeds.py` for the
full, current list) on a 15-minute schedule, plus two on-demand reputation
lookups (VirusTotal, EmailRep). Every scheduled item carries a cross-feed
risk score that powers a Top 25 Critical Threats page, alongside the main
feed dashboard and a live attack-sources map — three pages total. Built as a
personal project for ongoing threat awareness — not a production SOC tool,
but written cleanly enough to grow into one.

## Stack

- **Backend**: Python 3.12, FastAPI, httpx (async), APScheduler for the
  polling loop, aiosqlite for persistence. Feed results are cached in an
  in-memory dict and persisted to SQLite.
- **Frontend**: vanilla HTML/CSS/JS, no build step, no framework. Served
  directly by FastAPI's `StaticFiles` mount. Polls `/api/feeds` every 60s.
- **Deployment**: single Docker container via `docker-compose.yml`.
  `docker compose up --build -d`, exposed on `:8070`.

## Architecture

```
threat-feed-dashboard/
├── docker-compose.yml
├── data/                 # Docker volume mount — holds feeds.db (gitignored)
└── backend/
    ├── Dockerfile
    ├── requirements.txt
    ├── app.py            # FastAPI app: scheduler, cache, API routes, static mount
    ├── db.py             # SQLite helpers: init, save_snapshot, load_latest, get_daily_counts
    ├── feeds.py          # one fetch_* function per feed source + FEEDS registry
    ├── critical.py       # cross-feed Top-N ranking behind /api/critical (pure, no I/O)
    └── static/
        ├── index.html
        ├── style.css
        ├── app.js        # fetches /api/feeds, renders one column per feed
        ├── map.html      # second page — attack SOURCES map (Leaflet via CDN)
        ├── map.css
        ├── map.js        # fetches /api/feeds/dshield_map, plots lat/lon pins
        ├── critical.html # third page — Top 25 Critical Threats
        ├── critical.css
        └── critical.js   # fetches /api/critical: stat tiles, CSS bar charts, ranked list
```

**Key pattern — adding a feed**: every feed source is one `async def
fetch_x(client: httpx.AsyncClient, limit=...)` function in `feeds.py` that
returns a list of normalised dicts:
```python
{"id": str, "title": str, "detail": str, "severity": str|None,
 "source_url": str|None, "timestamp": str|None,
 "risk": _risk(score, category, reason, indicator=None)}
```
`risk` is what the Top Critical Threats page ranks on — give every new
fetcher one (0–100; 85+ critical, 70+ high, 50+ medium). Set `indicator`
only to a real cross-feed identifier (CVE ID, IP, URL), never a feed's own
row ID: `critical.py` merges items from different feeds that share one.
Register it in the `FEEDS` dict at the bottom of `feeds.py`. Nothing else
needs to change — `app.py` iterates `FEEDS` for the scheduler and API
routes, and `app.js` renders a column per key it receives from
`/api/feeds`. Don't special-case individual feeds in `app.py` or the
frontend; keep that logic inside each `fetch_*` function so the registry
pattern stays true.

**Top Critical Threats (`/api/critical`, `critical.py`)**: ranks every
cached item by its `risk.score`, then applies only feed-agnostic rules —
freshness penalty (−2/day after 24h, max −30; no timestamp = no penalty),
corroboration bonus (+5 per extra feed sharing an `indicator`, max +10), and
a per-feed cap (`max_per_source`, default 10) so no one feed fills the list.
Keep per-feed judgement in the `fetch_*` `risk` block, not in `critical.py`.

**Different pattern — on-demand lookup widgets**: VirusTotal (`/api/vt/lookup`)
and EmailRep (`/api/emailrep/lookup`) don't fit the scheduled-feed registry —
they query only when the user submits something, not on a timer, and return
a single result object rather than a list. These are one-off `@app.get`
routes in `app.py`, each with its own small frontend widget
(`#vt-widget`/`#emailrep-widget` in `index.html`, paired lookup/render
functions in `app.js`). Don't force a new on-demand lookup into the `FEEDS`
registry; follow the VT/EmailRep route+widget pattern instead.

**Cache shape** (`CACHE` dict in `app.py`, keyed by feed key):
```python
{"name": str, "updated": iso8601|None, "items": [...], "error": str|None}
```
On fetch failure, keep the previous items if you change this — currently
it clears items to `[]` on error inside `fetch_*` only if the exception
happens before building the list, but a failed refresh always overwrites
`CACHE[key]` with the error and empty state (see `refresh_feed` in
`app.py`). Worth revisiting before adding persistence.

## Commands

```bash
# run locally without Docker (from backend/)
pip install -r requirements.txt
uvicorn app:app --reload --port 8070

# run via Docker (from repo root)
docker compose up --build -d   # --build required any time backend/ files change
docker compose logs -f
docker compose down

# syntax check
python3 -m py_compile backend/app.py backend/feeds.py

# run tests (from backend/)
pip install -r requirements-dev.txt
pytest -q
```

`backend/tests/` covers `critical.py` (pure cross-feed ranking logic) and
`db.py` (SQLite persistence, including a regression test for the concurrent-
write "database is locked" bug — see Known constraints). Both are pure/local,
no network. `test_feeds_sans.py` covers `fetch_sans_isc` entity decoding via
`httpx.MockTransport` with a synthetic RSS fixture — follow that pattern for
other `fetch_*` functions (mock responses, don't hit live APIs).

## Known constraints / gotchas

- **SQLite needs a busy_timeout or concurrent feed saves hit "database is
  locked"** (confirmed Nov 2026). `refresh_all()` fans out one
  `save_snapshot()` call per feed via `asyncio.gather`; each opened its own
  connection with SQLite's default journal mode, which takes an exclusive
  lock during a write and fails instantly instead of waiting. Harmless with a
  handful of feeds, but near-guaranteed to collide once the feed count grows
  — it surfaced regularly at 14 feeds, misleadingly on whichever feed lost
  the race, not the one actually at fault. Fixed via a shared `_connect()`
  helper in `db.py` that sets `PRAGMA busy_timeout` on every connection (so
  writers queue instead of erroring) plus `PRAGMA journal_mode = WAL` set
  once in `init_db()`. Don't reintroduce a bare `aiosqlite.connect(DB_PATH)`
  — always go through `_connect()`.
- **iboss TLS inspection** re-signs container HTTPS with its own root CA
  (confirmed Nov 2026: every feed failing `self-signed certificate in
  certificate chain` only while the iboss client is on). Fix is trusting the
  root via `backend/certs/*.crt` (gitignored, added in the Dockerfile with
  `SSL_CERT_FILE`/`PIP_CERT`), never `verify=False`. Every target machine runs
  iboss, so start via `.\start.ps1` (runs `scripts/export-proxy-ca.ps1`, then
  `docker compose up --build -d`). The export is a no-op on non-iboss devices;
  the build warns if `backend/certs/` is empty. iboss validates the real
  upstream cert itself and returns 503 for bad ones, so trusting it doesn't
  hide upstream cert failures from `raise_for_status()`.
- **EmailRep requires a key, full stop** (confirmed Oct 2026 — unauthenticated
  requests return 429 `"the unauthenticated API is currently disabled.
  please use an API key"`, not a lower rate limit). Auth is a `Key` header,
  not `Authorization`/`X-Api-Key`. No public report page exists to link to
  (API-only product), so `emailrep_lookup` doesn't return a GUI URL the way
  `vt_lookup` does.
- **NVD fetch is CRITICAL-only, last 7 days** (`NVD_WINDOW_DAYS`,
  `cvssV3Severity=CRITICAL`). NVD returns oldest-first, so it pulls the whole
  window in one request (`resultsPerPage=2000`) and sorts newest-first locally
  rather than spending a second request on paging.
- **NVD rate limits unauthenticated requests hard** (5 req/30 min window
  roughly). If NVD starts 403ing, either back off `REFRESH_INTERVAL_MINUTES`
  in `app.py` or add an NVD API key (free) as a request header in
  `fetch_nvd_recent`.
- **SANS ISC RSS is HTML-entity-encoded inside CDATA** (confirmed Dec 2026):
  titles have one layer (`&#x5b;Guest Diary&#x5d;`), `<description>` is
  mangled past repair (`&&#x23&#x3b;x26&#x3b;…`). `fetch_sans_isc` decodes
  titles with `html.unescape` and builds detail from `<content:encoded>`
  (clean), falling back to description only if it decodes without `&#`
  fragments, else the InfoCON placeholder.
- **UK NCSC (`fetch_ncsc`) merges two RSS feeds** (news + threat reports).
  RSS aggregators reported the threat-report feed going quiet, so each feed is
  fetched independently and one failing is only logged; the column errors only
  if both fail. NCSC items have no severity, so `risk` is keyword-based (base
  40, 70 when the title matches `_NCSC_URGENT`). Not yet verified against the
  live feeds (dev container couldn't reach ncsc.gov.uk) — check item structure
  on first real run.
- **BleepingComputer (`fetch_bleepingcomputer`)** reads the public RSS feed
  (`/feed/`, no key). News items, so risk is low (20, or 45 when the headline
  matches `_BC_URGENT`); a CVE ID in the title is used as the `indicator` so
  the story corroborates KEV/NVD items. Not yet verified against the live
  feed (dev container couldn't reach bleepingcomputer.com) — if it 403s, the
  site's Cloudflare front may be rejecting the bot User-Agent.
- **abuse.ch API methods**: ThreatFox is POST-based (intentional). URLhaus
  switched from POST to GET (confirmed Aug 2026 — `"http_get_expected"` error).
  Don't revert URLhaus back to POST.
- **urlscan.io search requires an API key** (unauthenticated search returns
  403) and the free plan can't query the `verdicts.overall.malicious` field
  (confirmed Oct 2026 — `"Your current plan does not allow you to search
  field..."`; the `verdicts` object isn't even in the response). `fetch_urlscan`
  queries `task.tags:malicious` instead, which is free-tier accessible.
- **CrowdSec CTI free tier is a flat 50 queries/day** (per CrowdSec's own CTI
  product page). That's far below what the 15-minute dashboard refresh would
  burn through even at a handful of IPs per call, so `fetch_crowdsec`
  self-throttles independently of the scheduler: a module-level cache
  (`_crowdsec_cache` / `_CROWDSEC_COOLDOWN_MINUTES` in `feeds.py`) only hits
  the real API once per 3 hours and returns the last cached batch the rest of
  the time, at `limit=5` IPs — roughly 40 requests/day. The cooldown state is
  persisted to `crowdsec_state.json` next to `DB_PATH` (the `/data` volume),
  so container restarts don't burn fresh quota. A 429 also starts the
  cooldown (retry once per 3h, not every cycle); if a previous batch is
  cached it's served with a log warning, otherwise the column shows a
  "quota exhausted — next retry after HH:MM UTC" error.
- **DShield's per-IP lookup (`/api/ip/{ip}`) is too fragile to fan out** —
  confirmed Oct 2026: one extra call right after a `/api/topips` request
  tripped a shared "Too Many Requests... bots cranky" 300s cooldown, which
  looks like a community-wide limit rather than per-caller. `fetch_dshield_map`
  only uses DShield for the top-IPs list itself (no auth, fine in bulk) and
  geolocates via `ipwho.is` instead (free, HTTPS, no key). A module-level
  `_geo_cache` in `feeds.py` keyed by IP keeps lookups low since the same
  handful of scanners dominate the top-IPs list day to day — don't add
  per-IP calls back to DShield's own API without re-confirming it can take it.
- No auth on the dashboard itself — it's designed to sit on localhost/home
  network only. Anything exposing it further needs a reverse proxy with
  auth in front (Caddy/nginx/Tailscale), not auth built into the app.
- SQLite persistence is in `backend/db.py`, writing to `DB_PATH` (defaults
  to `./feeds.db`; Docker sets it to `/data/feeds.db` via the `data` volume).
  On startup, `app.py` warms the in-memory `CACHE` from the last persisted
  snapshot so the dashboard isn't blank after a restart. Snapshots older than
  7 days are pruned on every save. History is exposed at `/api/history/{key}`
  (returns per-day `avg_items`/`max_items`/`snapshots` counts).

## Conventions

- Keep the frontend dependency-free (no npm, no build step) — this is a
  personal project meant to stay easy to hack on and redeploy without a
  build pipeline.
- Feed fetchers should fail independently — one feed erroring must never
  take down the others or crash the scheduler (see the per-feed try/except
  in `refresh_feed`).
- Prefer adding config via environment variables (declared in
  `docker-compose.yml` under `environment:`) over hardcoding, especially
  for anything that becomes an API key.
