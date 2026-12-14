# Threat model: threat-feed-dashboard
<!-- threat-model-format: 1 -->

## System
A single-user, self-hosted dashboard: one Docker container (FastAPI + vanilla JS) that polls 14 public
threat-intel feeds every 15 minutes, caches them in memory and SQLite, ranks them on a Top Critical
Threats page, and offers on-demand VirusTotal and EmailRep lookups. The operator runs it on their own
Windows laptop with Docker Desktop, started via `start.ps1`. Every target machine sits behind iboss TLS
inspection. It is a personal awareness tool, not a production SOC service. `backend/tests/**` does not ship.

Deployment facts:
- Port 8070 is published on all host interfaces (`docker-compose.yml` `ports: "8070:8070"`).
- No authentication on the dashboard or API, by design (CLAUDE.md, "Known constraints").
- Intended reachability: localhost and home network only. Not exposed to the internet (assumed).
- One operator. No tenants, no accounts, no sessions.
- The repository is public on GitHub. CI (`.github/workflows/main.yml`) scans and builds every PR and
  push to `main`, and publishes the image to Docker Hub on pushes to `main`, `v*.*.*` tags and manual runs.

## Principals
- P1 Feed sources and their submitters: CISA, NVD, abuse.ch (ThreatFox, URLhaus), OpenPhish,
  Blocklist.de, OTX, CrowdSec, urlscan.io, SANS ISC/DShield, NCSC, Hacker News, BleepingComputer, ipwho.is.
  Controls: every field of every fetched item. Community feeds carry attacker-chosen URLs, titles,
  tags and descriptions by design. Trusted for: nothing.
- P2 Lookup APIs (VirusTotal, EmailRep). Controls: response bodies. Trusted for: nothing.
- P3 Websites the operator visits in the same browser. Controls: cross-site requests to
  `http://localhost:8070` (simple GET/POST, no-cors). Cannot read responses (no CORS). Trusted for: nothing.
- P4 Other hosts on the operator's network. Controls: any HTTP request to port 8070 (published on all
  interfaces). Trusted for: nothing (assumed: the network is not fully trusted when on public Wi-Fi).
- P5 CDNs (cdn.jsdelivr.net, unpkg.com). Controls: the Chart.js and Leaflet code the pages load.
  Trusted for: serving unmodified library code (assumed).
- P6 Corporate TLS-inspection proxy (iboss). Controls: TLS termination for all container egress.
  Trusted for: re-signing upstream TLS after validating it (CLAUDE.md, "iboss TLS inspection").
- P7 Operator. Controls: `.env` API keys, lookup queries, rebuilds. Trusted for: everything.
- P8 Pull request authors, including forks of the public repository. Controls: every file in the PR,
  including `backend/Dockerfile`, dependencies and workflow files, which CI checks out and builds.
  Trusted for: nothing.
- P9 Third-party CI components: the GitHub Actions used (`actions/*`, `docker/*`,
  `aquasecurity/trivy-action`) and the `semgrep/semgrep` image. Controls: the code that runs in CI jobs.
  Trusted for: running as published at the referenced tag or branch (assumed).

## Assets
- A1 API keys in the container environment: `ABUSECH_API_KEY`, `OTX_API_KEY`, `CROWDSEC_API_KEY`,
  `URLSCAN_API_KEY`, `VT_API_KEY`, `EMAILREP_API_KEY`.
- A2 Integrity of what the dashboard shows: the operator acts on the ranking and the lookups.
- A3 The operator's browser on the dashboard origin: script there can drive every API route.
- A4 Rate-limited and paid quota: VirusTotal, EmailRep, CrowdSec (50/day), NVD (unauthenticated limit).
- A5 The container and its mounts: `./data` (SQLite, CrowdSec state) and the build context.
- A6 Lookup inputs: email addresses and indicators the operator submits (personal data under UK GDPR).
- A7 The Docker Hub publishing credential (`secrets.DOCKERHUB_TOKEN`) and the integrity of published
  images: anyone who pulls the image runs what CI pushed.

## Wanted
- W1 Stored script execution in any page (`index.html`, `critical.html`, `map.html`) from feed or
  lookup-response content. Where: S1, S2. Why: P1 content is attacker-chosen by design. (assumed)
- W2 Disclosure of an API key through a response, an error message, a log line, a snapshot, or a
  request sent to the wrong host. Where: S1, S3, S4. Why: A1. (assumed)
- W3 A request from P3 or P4 that spends A4 quota, uses an API key, or changes state. Where: S3, S4.
  Why: no auth, port on all interfaces, browser on the same machine. (assumed)
- W4 An upstream request whose path, query or host the lookup input influences beyond the intended
  resource, while carrying an API key. Where: S4. (assumed)
- W5 Code execution, file write, or unbounded resource use in the container from parsing feed data.
  Where: S1, S5. (assumed)
- W6 TLS verification weakened or bypassed, an unpinned dependency, or certificate or secret material
  that git tracks. Where: S6. (assumed)
- W7 A path where P8 code obtains `DOCKERHUB_TOKEN` or a write-scoped token, or where an image reaches
  Docker Hub without passing the Semgrep and Trivy gates. Where: S7. Why: A7, public repo. (assumed)

## Not wanted
- N1 Missing authentication on the dashboard and API as such.
  Reason: accepted design; anything exposed further must go behind a reverse proxy with auth, not auth
  in the app. Source: CLAUDE.md, "Known constraints". This does not cover W3: a cross-site request from
  P3 is not an exposure choice.

## Validation
- V1 An XSS finding names the feed or lookup, the field, and the render path to an `innerHTML`,
  attribute or `href` sink that skips `escapeHtml` or `safeUrl`. (assumed)
- V2 A cross-site finding names the exact request a web page can send (method, content type, no-cors)
  and the effect it has without reading the response. (assumed)
- V3 A parser or fetcher finding uses a synthetic fixture with `httpx.MockTransport`, as in
  `backend/tests/test_feeds_sans.py`. Never live feed or lookup APIs.
- V4 Tests: `pip install -r requirements-dev.txt && pytest -q` from `backend/`.

## Surfaces
### S1 Scheduled feed ingestion
- paths: `backend/feeds.py`, `backend/critical.py`
- reached by: P1, P6
- input: JSON, RSS/XML and plain-text bodies from 14 feed URLs and `ipwho.is`, every 15 minutes
- invariants:
  - I1 A failing fetcher only marks its own feed as errored; others and the scheduler continue.
    Enforced: `backend/app.py` `refresh_feed` (try/except per feed).
  - I2 CrowdSec CTI is called at most once per cooldown, across restarts and after a 429.
    Enforced: `backend/feeds.py` `fetch_crowdsec`, `_crowdsec_load_state`, `_crowdsec_save_state`.
  - I3 SANS ISC text is entity-decoded before storage, so the frontend escapes it once.
    Enforced: `backend/feeds.py` `fetch_sans_isc`, `_html_to_text`.
  - I4 `critical.py` merges items across feeds only on a real indicator (CVE, IP, URL), never a feed row
    ID. Enforced: `backend/critical.py` `build_critical`.
- sinks: `CACHE`, `db.save_snapshot`, every frontend renderer (S2), `ET.fromstring` on remote XML

### S2 Frontend rendering
- paths: `backend/static/**`
- reached by: P1 (via S1 data), P2 (via S4 data), P5
- input: `/api/feeds`, `/api/critical`, `/api/feeds/dshield_map`, lookup JSON
- invariants:
  - I5 Every third-party string goes through `escapeHtml` before it reaches `innerHTML` or a Leaflet popup.
    Enforced: `backend/static/app.js` `escapeHtml`, `backend/static/critical.js` `escapeHtml`,
    `backend/static/map.js` `escapeHtml`.
  - I6 A third-party URL becomes an `href` only through `safeUrl` (http/https only), and links open with
    `rel="noopener"`. Enforced: `backend/static/app.js` `safeUrl`, `backend/static/critical.js` `safeUrl`.
- sinks: `innerHTML`, `href`, `marker.bindPopup`

### S3 HTTP API and static server
- paths: `backend/app.py`
- reached by: P3, P4, P7
- input: path parameter `key`, query parameters `days`, `limit`, `max_per_source`, `POST /api/refresh`
- invariants:
  - I7 No CORS middleware: other origins cannot read API responses. Enforced: `backend/app.py` (comment above `CACHE`).
  - I8 `/api/critical` clamps `limit` and `max_per_source` to 1–100. Enforced: `backend/app.py` `get_critical`.
  - I9 `/api/history/{key}` accepts only keys in `FEEDS`. Enforced: `backend/app.py` `get_feed_history`.
- sinks: `refresh_all` (upstream calls and quota), `db.get_daily_counts`

### S4 On-demand lookups
- paths: `backend/app.py`
- reached by: P7, and P3/P4 through S3
- input: query string `q` on `/api/vt/lookup` and `/api/emailrep/lookup`
- invariants:
  - I10 API keys come only from the environment, are sent only to the lookup host, and the response is
    built field by field, so it never echoes headers or keys.
    Enforced: `backend/app.py` `vt_lookup`, `emailrep_lookup`.
  - I11 The VT resource type is chosen by `_vt_classify` (URL, IP, hash, else domain).
    Enforced: `backend/app.py` `_vt_classify`.
- sinks: outbound `httpx` requests to virustotal.com and emailrep.io carrying `x-apikey` / `Key`

### S5 Persistence
- paths: `backend/db.py`
- reached by: P1 (stored item content)
- input: feed items as JSON; `feed_key` and `days` from S3
- invariants:
  - I12 All SQL is parameterised. Enforced: `backend/db.py` `save_snapshot`, `load_latest_snapshot`,
    `get_daily_counts`.
  - I13 Every connection sets `busy_timeout`; snapshots older than 7 days are pruned on save.
    Enforced: `backend/db.py` `_connect`, `save_snapshot`.
- sinks: SQLite file under `/data`

### S6 Build, deploy and supply chain
- paths: `backend/Dockerfile`, `backend/requirements*.txt`, `docker-compose.yml`, `start.ps1`,
  `scripts/**`, `.gitignore`
- reached by: P5, P6, P7
- input: base image, PyPI packages, exported root CAs in `backend/certs/`, `.env`
- invariants:
  - I14 Extra root CAs are added to the trust store, and TLS verification stays on.
    Enforced: `backend/Dockerfile` (`update-ca-certificates`, `SSL_CERT_FILE`).
  - I15 The CA export copies only unexpired public roots without private keys.
    Enforced: `scripts/export-proxy-ca.ps1` (`HasPrivateKey` / `NotAfter` filter).
  - I16 `.env`, `data/` and `backend/certs/*` are never tracked. Enforced: `.gitignore`.
  - I17 Python dependencies are pinned to exact versions. Enforced: `backend/requirements.txt`.
- sinks: container image, host port binding

### S7 CI pipeline and image publishing
- paths: `.github/workflows/**`
- reached by: P7, P8 (pull_request), P9
- input: PR and branch contents, tags, action and container image references
- invariants:
  - I18 The default `GITHUB_TOKEN` is read-only. Enforced: `.github/workflows/main.yml` `permissions: contents: read`.
  - I19 Docker Hub login and push never run on `pull_request` events.
    Enforced: `.github/workflows/main.yml` job `build-scan-push`, steps `Log in to Docker Hub` and
    `Push image` (`if: github.event_name != 'pull_request'`).
  - I20 An image is pushed only after Semgrep, the Trivy filesystem scan and the Trivy image scan pass
    with no HIGH/CRITICAL findings. Enforced: `.github/workflows/main.yml` `needs:` chain
    (`semgrep` -> `source-scan` -> `build-scan-push`) and Trivy `exit-code: "1"`.
- sinks: `docker/login-action` with `secrets.DOCKERHUB_TOKEN`, `docker/build-push-action` with `push: true`

## Global invariants
- G1 No outbound call disables TLS verification (`verify=False`). Enforced: `backend/app.py` and
  `backend/feeds.py` (default `httpx.AsyncClient`), `backend/Dockerfile` `SSL_CERT_FILE`.
- G2 Secrets come only from environment variables, never from source. Enforced: `docker-compose.yml`
  `environment:`, `.gitignore` `.env`.
