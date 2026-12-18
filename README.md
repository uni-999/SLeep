# SLeep

[![Test](https://github.com/uni-999/SLeep/actions/workflows/test.yml/badge.svg)](https://github.com/uni-999/SLeep/actions/workflows/test.yml)
[![Publish](https://github.com/uni-999/SLeep/actions/workflows/publish.yml/badge.svg)](https://github.com/uni-999/SLeep/actions/workflows/publish.yml)

SLeep is a multi-tenant security posture platform for collecting host facts,
matching applicable CVEs, clustering security-relevant activity, and producing
explainable remediation plans.

## Repository layout

- `apps/web`: SOC analyst workspace built with React, TypeScript, and Vite.
- `services/api`: tenant-scoped FastAPI API backed by PostgreSQL and Alembic migrations.
- `services/vulndb`: updater for the global vulnerability knowledge base (OSV Debian/Ubuntu, EPSS, CISA KEV).
- `docs/product-plan.md`: accepted product decisions, MVP boundary, and deferred work.
- `docs/vulnerability-database.md`: design of the vulnerability knowledge base (in Russian).
- `compose.yaml`: provider-neutral self-hosted web, API, and updater stack behind Caddy.

The API stores product state in PostgreSQL and accepts inventory snapshots
from device agents authenticated by per-device tokens. CVE matching and the Go
agent are being implemented (`docs/cve-minimum.md`).

## Run the full stack

```bash
cp .env.example .env
docker compose up --build -d
```

Set `SLEEP_SEED_DEMO=true` in `.env` for sample data, open `http://localhost:8080`
and sign in as `admin@sleep.local` (or `analyst@sleep.local`) with the password
`sleep-local-demo`. Accounts are created with `python -m sleep_api.admin user create`. Deployment,
production secrets, and custom-domain instructions are in
[`docs/self-hosting.md`](docs/self-hosting.md).
