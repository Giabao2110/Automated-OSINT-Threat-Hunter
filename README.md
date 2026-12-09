# CyberSentinel AI

[![tests](https://github.com/Giabao2110/Automated-OSINT-Threat-Hunter/actions/workflows/tests.yml/badge.svg)](https://github.com/Giabao2110/Automated-OSINT-Threat-Hunter/actions/workflows/tests.yml)

Hackathon MVP backend for automated OSINT threat hunting (2-person team, March 2026).
Upstream team repo: <https://github.com/tadxeuh/Automated-OSINT-Threat-Hunter>.
Everything runs locally; AWS pieces (Bedrock, SNS) are optional and were not deployed.

Core flow: GitHub code search -> analyze -> optional alert.

## My contribution (Le Ngo Gia Bao, git author `Giabao2110`)

Numbers below come from `git log` / `git blame` on the hackathon history up to
commit `11a7fae` (both branches, 20–21 March 2026). Git shows authorship, not
how the code was written.

| | Giabao2110 | Dat Vu (teammate) |
|---|---|---|
| Commits (31 total) | 23 (22 non-merge + 1 merge) | 8 (6 non-merge + 2 merges) |
| Lines changed, non-merge | +3,837 / −1,717 | +6,228 / −279 |
| Python lines changed | +2,698 / −931 (20 `.py` paths) | +620 / −159 (9 `.py` paths) |
| Frontend lines changed | +15 / −4 | +5,054 / −110 (36 files) |
| Tests at `11a7fae` | 20 of 24 | 4 of 24 (`test_dev_server.py`) |

What `git blame` at `11a7fae` attributes to me:

- `lambda_handler.py` (event parsing, stable verdict contract, structured logs),
  `analyzer.py` (heuristics, segment bundling, Bedrock call + fallback),
  `pipeline.py`, `cli.py`, `web_server.py` — all lines.
- `collector.py` (single-page GitHub code search with `per_page=5`;
  reports rate-limit / `Retry-After` headers on 403/429 but does not retry
  or paginate; malformed-payload handling), `config.py`, `models.py`, `notifier.py` (SNS
  best-effort) — all but 1–2 lines.
- Tests: `test_analyzer.py`, `test_cli.py`, `test_collector.py`,
  `test_lambda_handler.py`; `Dockerfile`, `render.yaml`.

Teammate's part: the React/Vite frontend (`frontend/`), the stdlib bridge
`dev_server.py` + `test_dev_server.py`, `scripts/smoke_e2e.py` and
`scripts/run_prod_e2e.sh`, about half of this README.

An early SAM/CI workflow from the first commits was removed on 21 March
(`05447f6`); the current `tests.yml` workflow was added later (see below).

## AI-assisted changes (December 2026)

The following were written by an AI coding assistant (Claude Code) on
2026-12-09 on branch `improve/api-tests-20261209` (pending my review) and are
**not** part of the hackathon work above:

- `.github/workflows/tests.yml` — CI running pytest on Python 3.10 and 3.12.
- `src/cybersentinel/ranking.py` + `tests/test_ranking.py` — event dedupe by
  fingerprint and heap-based top-k alerts (O(n log k)).
- `src/cybersentinel/store.py`, `src/cybersentinel/api.py` + `tests/test_api.py`
  — small FastAPI + SQLite service around the existing pipeline.
- This README's contribution/API sections, `pyproject.toml` extras, `.gitignore`.

## What’s Included

- GitHub code-search collector (REST API)
- Heuristic analyzer with optional Bedrock inference
- Optional SNS notifier (best-effort)
- Lambda-style handler plus a local CLI runner

## Project Layout

```text
src/cybersentinel/
  analyzer.py
  cli.py
  collector.py
  config.py
  lambda_handler.py
  models.py
  notifier.py
  pipeline.py
  dev_server.py   # stdlib bridge for the frontend
  web_server.py   # serves built frontend + API (Docker)
  ranking.py      # dedupe + heap top-k (Dec 2026, AI-assisted)
  store.py        # SQLite repository (Dec 2026, AI-assisted)
  api.py          # FastAPI service (Dec 2026, AI-assisted)
prompts/
  system_prompt.txt
tests/
  test_analyzer.py
  test_cli.py
  test_collector.py
  test_dev_server.py
  test_lambda_handler.py
  test_ranking.py # Dec 2026, AI-assisted
  test_api.py     # Dec 2026, AI-assisted
```

## Quick Start

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .[dev]
pytest          # 51 tests: 24 original + 11 ranking + 16 API
```

The API tests use FastAPI's `TestClient` and a temporary SQLite file per test
(`tmp_path`), so they never touch a real database. If `fastapi`/`httpx` are not
installed they are skipped and the original 24 tests still run.

## FastAPI + SQLite service (optional)

```powershell
pip install -e .[api] uvicorn
$env:CYBERSENTINEL_DB="cybersentinel.db"
uvicorn cybersentinel.api:app --reload
```

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | `{"ok": true, "events_stored": N}` |
| POST | `/events` | Ingest `{"events": [{"source", "query", "raw_text"}]}` (1–500). Events are deduplicated by fingerprint within the batch and against the DB; only new events are analyzed (same `process_threat_input` pipeline as the Lambda handler) and alerted. |
| GET | `/events/{id}` | One stored event with its verdict, 404 if missing |
| GET | `/alerts/top?k=5` | The k most urgent threat alerts (1 ≤ k ≤ 100), ranked by severity → seen count → recency. Raw text is not returned. |

Dedupe: fingerprint = SHA-256 of lower-cased source/query + whitespace-collapsed
raw text (secret case is kept). Top-k: bounded min-heap of size k, O(n log k)
time and O(k) memory, instead of sorting all n alerts (O(n log n)).

## CLI Usage

End-to-end (collect + analyze):

```powershell
python -m cybersentinel.cli --source github --query "acme password"
```

Analyze direct text (no collector):

```powershell
python -m cybersentinel.cli --source github --query "acme leak" --raw-text "BEGIN RSA PRIVATE KEY"
```

## Demo UI

A demo-ready frontend lives in `frontend/` and talks to the existing handler through a tiny local bridge server.

Backend bridge:

```powershell
python -m cybersentinel.dev_server
```

Frontend:

```powershell
cd frontend
npm install
npm run dev
```

The Vite app proxies `/api/*` requests to `http://127.0.0.1:8000`, and the backend bridge exposes:

- `GET /api/health`
- `POST /api/analyze`
- `POST /api/collect`
- `GET /api/system-status`

Frontend routes:

- `/` - Triage Dashboard
- `/collector` - Hunt & Collect
- `/alerts` - Alert Center
- `/settings` - System / Integration Health

Notes:

- Alert Center is browser-local only and uses local storage for demo persistence
- Collector results are real backend responses from the Python GitHub collector bridge
- `Send to Analyze` prefills the dashboard with collected data but does not auto-run analysis

## Backend Bridge Contracts

Health:

```json
{
  "ok": true,
  "message": "Backend connected"
}
```

Collect:

```json
POST /api/collect
{
  "source": "github",
  "query": "acme password"
}
```

```json
{
  "ok": true,
  "record": {
    "source": "github",
    "query": "acme password",
    "raw_text": "..."
  }
}
```

System status:

```json
{
  "ok": true,
  "backend_ok": true,
  "collector_enabled": true,
  "github_token_configured": false,
  "bedrock_enabled": false,
  "sns_enabled": false
}
```

## Deploy (Public Web URL)

Easiest path is deploying the included `Dockerfile` (builds the Vite UI + serves it from the same Python server):

- Entry point: `python -m cybersentinel.web_server`
- Health check: `/api/health`
- Port: from `$PORT` (defaults to `8000`)

Render (recommended):

1. Push this repo to GitHub.
2. In Render: **New** → **Blueprint** → select the repo (it will detect `render.yaml`).
3. Deploy and open the generated URL.

## Bedrock Configuration

## Production-Like E2E Check

Run a one-command smoke flow that validates backend API behavior and frontend build output:

```bash
./scripts/run_prod_e2e.sh
```

What it does:

- builds frontend assets
- starts backend bridge locally on `127.0.0.1:8000`
- runs smoke checks for:
  - `GET /api/health`
  - `POST /api/analyze` (benign sample)
  - `POST /api/analyze` (critical sample)

You can override defaults:

```bash
PYTHON_BIN=python3 BACKEND_PORT=8000 ./scripts/run_prod_e2e.sh
```

## GitHub Token (Optional)

For higher rate limits:

```powershell
$env:GITHUB_TOKEN="ghp_your_token_here"
```

## Bedrock (Optional)

```powershell
$env:AWS_REGION="us-east-1"
$env:CYBERSENTINEL_BEDROCK_MODEL_ID="anthropic.claude-3-haiku-20240307-v1:0"
```

If Bedrock is unavailable, analysis falls back to the deterministic heuristic path.

## SNS (Optional)

```powershell
$env:CYBERSENTINEL_SNS_TOPIC_ARN="arn:aws:sns:us-east-1:123456789012:cybersentinel-alerts"
$env:CYBERSENTINEL_ALERT_THRESHOLD="CRITICAL"
```

If SNS or `boto3` is unavailable, alerts are still returned in the handler/CLI output for demo purposes.
