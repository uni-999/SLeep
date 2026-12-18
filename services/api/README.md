# SLeep API

The API exposes tenant-scoped devices, inventory snapshots, CVE findings,
clustered events, and safe probe jobs. Product state is stored in PostgreSQL via
SQLAlchemy, and schema changes are managed with Alembic.

The main Compose stack keeps PostgreSQL on an internal network. For local API
development, start only the database with the development override, which
publishes it on `127.0.0.1:5432` (set `POSTGRES_DEV_PORT` to change the port):

```bash
# from the repository root, with .env created from .env.example
docker compose -f compose.yaml -f compose.dev.yaml up -d postgres
```

Then run the API on the host:

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'           # also installs sleep-vulndb from ../vulndb
export SLEEP_DATABASE_URL='postgresql+psycopg://sleep:sleep@localhost:5432/sleep'
alembic upgrade head
python -m sleep_api.seed
uvicorn sleep_api.main:app --reload
```

The container entrypoint applies migrations automatically. Demo seed data is
created only when `SLEEP_SEED_DEMO=true`; seeding is idempotent and disabled by
default. Compose passes database credentials as separate environment variables,
so reserved URL characters are safe in generated passwords. A manually supplied
`SLEEP_DATABASE_URL` must still be a valid, percent-encoded URL. Disabling the
seed does not remove demo records that were created previously.

The API reads the global vulnerability knowledge base (schema `vulndb`) through
the `sleep-vulndb` package from `services/vulndb`, so the version comparison and
lookup code exist in one place. `pyproject.toml` refers to that directory
(`sleep-vulndb @ {root:parent:uri}/vulndb`), so pip never looks the package up
on PyPI. It is installed as a regular, not editable, package: after changing
code in `services/vulndb`, run `pip install -e ../vulndb` to work on both at
once. For the same reason the Docker image is built from the repository root:

```bash
docker build -f services/api/Dockerfile .    # what compose.yaml does
```

## Agent snapshots

Agents send inventory snapshots to `POST /v1/agent/snapshots` (behind the
gateway: `/api/v1/agent/snapshots`) with `Authorization: Bearer slp_…`. The
token identifies the device and its organization; a session cookie is not
accepted here. The body is the snapshot schema version 1 (`InventorySnapshot`
in `models.py`, documented in `/docs` and in `docs/cve-minimum.md`, 6.1), JSON,
optionally gzip-compressed, at most 10 MiB before and after decompression.
Parsing and database writes run in the thread pool, not on the event loop.
The answer is `202 accepted` for new content and `200 unchanged` when the
content (OS and packages) equals the latest snapshot. Matching runs later, in a
separate process.

Devices and tokens are managed from the command line or, by an administrator, from
the account page of the web app (`/v1/devices`). Tokens are shown once
on stdout; the database keeps only their SHA-256. A device has one active
token: issuing a new one revokes the previous one.

```bash
python -m sleep_api.admin org create --id org-acme --name "ACME"
python -m sleep_api.admin device create --org org-acme --id web-01 --role "Web"   # prints the first token
python -m sleep_api.admin device token --org org-acme --id web-01    # rotate
python -m sleep_api.admin device revoke --org org-acme --id web-01
```

In the Compose stack run them as `docker compose exec -T api python -m sleep_api.admin …`.

## CVE matching

`sleep_api.matcher` turns the latest snapshot of a device into `cve_findings`
(`docs/cve-minimum.md`, 6.4): it maps the OS to an OSV ecosystem, checks that
the knowledge base is loaded for it, looks up every source package in one
batch through `sleep-vulndb`, and opens, refreshes, resolves (`resolved_at`)
or reopens findings with their reason, confidence, evidence and
recommendation. When it cannot answer (no snapshot, unsupported OS, knowledge
base not ready, error) it leaves the findings alone and records why in
`devices.match_status` and `match_detail`.

In the Compose stack it runs as the `matcher` service (same image, its own
entrypoint). Every 15 seconds (`SLEEP_MATCHER_TICK_SECONDS`) it re-matches the
devices that have a new snapshot, every device after a knowledge-base update,
and devices never matched before; a device whose matching failed is retried
after 5 minutes (`SLEEP_MATCHER_ERROR_RETRY_MINUTES`). Its healthcheck reads
the heartbeat that each completed tick writes.

```bash
python -m sleep_api.matcher run                                    # the loop
python -m sleep_api.matcher once                                   # every device, once
python -m sleep_api.matcher once --org org-demo --device prod-web-01
python -m sleep_api.matcher health
```

Each finding gets a priority from 0 to 100 with its reasons
(`sleep_api.risk`, `docs/cve-minimum.md` 6.5): CVSS for the impact, the CISA
KEV flag or the EPSS percentile for the likelihood. A device's `risk_score`
is the highest priority among its active findings and `risk_finding` names
that CVE; like the CVE counters, both are computed on read, never stored.

The API lists and counts only active (not resolved) findings, highest
priority first. A device is
`online` if its agent reported in the last 150 minutes
(`SLEEP_DEVICE_OFFLINE_AFTER_MINUTES`).

## Workspace API

- `GET /v1/devices`: devices with their CVE counters, risk, OS ecosystem,
  last snapshot time and matching state (`match_status`, `match_detail`).
- `GET /v1/devices/{id}/cves`: a page `{items, total, limit, offset}` of the
  device's findings, highest priority first; filters `severity`, `kev`,
  `has_fix`, `include_resolved`, search `q`, paging `limit` (≤ 200) and
  `offset`.
- `GET /v1/devices/{id}/cves/{cve_id}`: one finding with its evidence,
  active or resolved.
- `GET /v1/knowledge-base/status`: when each knowledge-base source last
  updated (global data, no organization header).

The web app's TypeScript types are generated from `openapi.json` in this
directory. After changing `models.py` or `main.py`, regenerate it; a test fails
while it is out of date:

```bash
python -m sleep_api.openapi > openapi.json
cd ../../apps/web && pnpm gen:api
```

Every analyst-facing route requires a session: `POST /v1/auth/login` checks the
e-mail and password (argon2id) and sets the HttpOnly `sleep_session` cookie. The
organization and the role (`admin` or `analyst`) come from the session;
`X-Organization-ID` is ignored. Requests that change something also need the
`X-SLeep-CSRF: 1` header. Accounts are created with
`python -m sleep_api.admin user create`; the account routes (`/v1/account…`)
let users change their name, password and sessions, and administrators manage
devices, agent tokens (`/v1/devices`, `/v1/devices/{id}/token`) and accounts
(`/v1/users`). The logic lives in `auth.py`; the tests are in `tests/test_auth.py`.

Device `cve_count` and `critical_cve_count` are computed from `cve_findings` on
every read; they are not stored on the device row.

Run the unit and SQLite migration checks with `pytest`. To include the PostgreSQL
migration check, provide an empty disposable database, for example one created
in the development container:

```bash
docker compose -f compose.yaml -f compose.dev.yaml exec postgres createdb -U sleep sleep_test
SLEEP_TEST_DATABASE_URL='postgresql+psycopg://sleep:sleep@localhost:5432/sleep_test' pytest
```
