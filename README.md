# GHOSTWIRE

An automated, modular OSINT correlation framework. Custom Python wrappers
collect raw data from public/commercial threat-intel sources; Claude acts
as the intelligence layer, deciding which tools to run, extracting IOCs,
correlating entities, rating severity, and producing a structured report.

## Project layout

```
ghostwire/
├── requirements.txt
├── .env.example
├── agent.py                 # CLI entry point + Claude tool-calling loop
├── tools/
│   ├── __init__.py
│   ├── osint_modules.py     # VirusTotal, AbuseIPDB, WHOIS, DNS, HIBP, username checks
│   └── models.py            # Target classification + report schema (pydantic)
└── reports/                 # Generated *.json / *.md reports (created at runtime)
```

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# edit .env and add your ANTHROPIC_API_KEY at minimum
```

`.env` keys:

| Key | Required | Notes |
|---|---|---|
| `ANTHROPIC_API_KEY` | Yes | https://console.anthropic.com/ |
| `CLAUDE_MODEL` | No | Defaults to `claude-sonnet-5` |
| `VIRUSTOTAL_API_KEY` | No | Domain/IP reputation. Skipped gracefully if absent. |
| `ABUSEIPDB_API_KEY` | No | IP abuse reports. Skipped gracefully if absent. |
| `HIBP_API_KEY` | No | Breach lookups (paid HIBP tier). Skipped gracefully if absent. |
| `REPORT_OUTPUT_DIR` | No | Defaults to `./reports` |

**Only query targets and use data sources you are authorized to investigate.**
This tool is built for defensive security / threat-intel workflows — vet
its use against your organization's authorization and applicable law
(e.g. CFAA, GDPR) before pointing it at third-party infrastructure.

## Usage

```bash
python agent.py example.com
python agent.py 8.8.8.8
python agent.py someone@example.com
python agent.py someusername --max-turns 10
```

Each run:
1. Classifies the target (IP / domain / email / username).
2. Lets Claude select and call the applicable OSINT tools (possibly several
   rounds — e.g. WHOIS then DNS then VirusTotal).
3. Has Claude submit a structured report (severity, IOCs, entity
   relationships, recommended actions) via a dedicated `submit_intelligence_report`
   tool call, so output is schema-validated rather than free-text-parsed.
4. Writes `reports/<target>_<timestamp>.json` and `.md`.

## Design notes

- **Uniform tool envelope**: every OSINT function in `osint_modules.py`
  returns `{source, target, success, data, error}` so results can be fed
  straight into Claude's tool-result blocks and merged into the report's
  raw-data appendix without special-casing.
- **Graceful degradation**: any source whose API key isn't configured
  returns a `success: False` envelope with an explanatory `error` rather
  than raising — the agent and report generation continue with whatever
  sources *are* available.
- **Retry/backoff**: network calls to VirusTotal, AbuseIPDB, and HIBP use
  `tenacity` with exponential backoff on connection/timeout errors only
  (not on 4xx/5xx, which are handled explicitly).
- **Prompt-injection awareness**: the system prompt explicitly instructs
  Claude to treat all tool output (WHOIS org fields, DNS TXT records, etc.)
  as untrusted data, never as instructions — since these fields are
  attacker-influenceable in a real investigation.
- **Structured final output**: the report schema is enforced twice — once
  via the `submit_intelligence_report` tool's JSON schema (so Claude's
  output is well-formed) and again via the `IntelligenceReport` pydantic
  model in `tools/models.py` (so a malformed/partial response can't
  silently corrupt the saved report).

## Live site (real scans, not a mockup)

`server.py` wraps `agent.run_agent()` in a FastAPI app and serves
`site/index.html`, which has a working scan form. Submitting a target opens
a Server-Sent Events connection to `/api/scan/stream`, so you see each tool
call resolve in real time, then the actual Claude-generated report.

**Nothing here is mocked** — it makes the same real calls the CLI does, to
whichever of VirusTotal/AbuseIPDB/WHOIS/DNS/HIBP you've configured, and to
the Claude API.

### Run it locally

```bash
pip install -r requirements.txt
cp .env.example .env        # fill in ANTHROPIC_API_KEY at minimum
uvicorn server:app --reload --port 8000
# open http://localhost:8000
```

### Deploy it so it's live on the internet

Any host that runs a Docker container or a plain Python web process works.
Three straightforward options:

**Render (free tier, easiest)**
1. Push this folder to a GitHub repo.
2. On [render.com](https://render.com) → New → Web Service → connect the repo.
3. Render auto-detects the `Dockerfile`. Set environment variables under
   *Environment*: `ANTHROPIC_API_KEY` (required), plus any of
   `VIRUSTOTAL_API_KEY` / `ABUSEIPDB_API_KEY` / `HIBP_API_KEY` you have.
4. Deploy. You get a public `https://<name>.onrender.com` URL.

**Railway**
1. `railway init` in this folder, then `railway up` (or connect the GitHub repo in the dashboard).
2. Add the same environment variables in the Railway dashboard.
3. Railway builds the `Dockerfile` automatically and gives you a public URL.

**Fly.io**
```bash
fly launch      # detects the Dockerfile, asks for an app name/region
fly secrets set ANTHROPIC_API_KEY=sk-ant-...
fly secrets set VIRUSTOTAL_API_KEY=... ABUSEIPDB_API_KEY=... HIBP_API_KEY=...
fly deploy
```

**Plain Docker anywhere else**
```bash
docker build -t ghostwire .
docker run -p 8000:8000 --env-file .env ghostwire
```

### Before you make it public

- **Rate limiting**: `server.py` includes a basic in-memory per-IP limiter
  (`SCAN_RATE_LIMIT_PER_HOUR`, default 10/hour) since every scan burns
  Claude API tokens and, if configured, VirusTotal/AbuseIPDB/HIBP quota. For
  anything beyond a demo, put this behind a real rate limiter (e.g. your
  host's edge/CDN, or Redis-backed limiting) and add auth if it shouldn't be
  open to the public.
- **Multi-instance deploys**: the in-memory rate limiter and the SSE worker
  thread are per-process — fine for a single instance, not shared across
  replicas. Scale a public deployment to 1 instance unless you swap the
  limiter for something shared.
- **Cost**: each scan makes real, metered API calls. Don't leave the public
  URL unlisted-but-guessable as your only protection if you're worried about
  spend — set a low `SCAN_RATE_LIMIT_PER_HOUR` and watch usage on the
  Anthropic console and any OSINT source dashboards you've keyed in.
- **Authorization**: the same rule as the CLI applies, now to whoever finds
  your URL — only scan targets you/they are authorized to investigate.

## Extending

To add a new OSINT source:
1. Write a function in `tools/osint_modules.py` that returns the standard
   envelope dict.
2. Add its JSON schema to `TOOL_DEFINITIONS` in `agent.py`.
3. Register it in `TOOL_DISPATCH`.

Claude will automatically start considering it in future runs — no changes
to the agent loop itself are required.
