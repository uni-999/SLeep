# Self-hosting SLeep

SLeep no longer requires ChatGPT Sites, Vinext, Wrangler, or Cloudflare Workers.
The web client is a static Vite application, the API is a FastAPI service,
PostgreSQL stores product state, and Caddy is the only public entry point.

## Local launch

```bash
cp .env.example .env
docker compose up --build -d
```

Open `http://localhost:8080` and sign in. With `SLEEP_SEED_DEMO=true` (below)
the demo accounts are `admin@sleep.local` (administrator) and
`analyst@sleep.local` (analyst), both with the password `sleep-local-demo`.
Without demo data, create the first account yourself (see "Analyst accounts").
The API health endpoint is available at `http://localhost:8080/api/health`, and
its OpenAPI UI is at `http://localhost:8080/api/docs`.

Local `.env` sets `SLEEP_SESSION_COOKIE_SECURE=false`, because browsers such as
Safari drop `Secure` cookies on plain `http://localhost`. Keep it `true` (the
default) on any host served over HTTPS.

The stack refuses to start when `.env` does not define `POSTGRES_PASSWORD` or
`VULNDB_DB_PASSWORD`. `BASIC_AUTH_USER` and `BASIC_AUTH_HASH` from older `.env`
files are no longer used and can be deleted. An `.env`
created before the vulnerability database got its own role lacks
`VULNDB_DB_PASSWORD`: copy that line from `.env.example`.

Set `SLEEP_SEED_DEMO=true` in `.env` before the first start when a sample
organization, devices, an inventory snapshot, and events are useful (CVE
findings are produced by matching, not seeded). With the default `false`, the database starts
empty and waits for real inventory data. Changing the flag to `false` later only
stops future seeding; it does not delete demo records that already exist.

Stop the stack without deleting its TLS state:

```bash
docker compose down
```

## Production host

The initial deployment needs a Linux VM with Docker Engine, the Compose plugin,
and inbound TCP ports 80 and 443. UDP 443 is optional but enables HTTP/3.

1. Point the domain's A and, if used, AAAA records to the VM.
2. Copy the repository to the VM and create `.env` from `.env.example`.
3. Set the public hostname, standard ports, and new secrets:

```dotenv
APP_HOST=app.example.by
HTTP_PORT=80
HTTPS_PORT=443
POSTGRES_PASSWORD=replace-with-a-long-random-secret
VULNDB_DB_PASSWORD=replace-with-another-long-random-secret
SLEEP_SESSION_COOKIE_SECURE=true
SLEEP_SEED_DEMO=false
```

   Never reuse the local `.env.example` values on a public host, and never seed
   demo data there: the demo password is public.

4. Start the stack:

```bash
docker compose up --build -d
```

Caddy obtains and renews the public TLS certificate automatically. The API is
published under the same origin at `/api`; its container and PostgreSQL are not
exposed directly. Alembic migrations run before every API start and PostgreSQL
data is retained in the `postgres_data` Docker volume.

## Troubleshooting the web image build

`pnpm install` inside the web image downloads about 440 packages from
`registry.npmjs.org`. On an unstable connection a single request can fail with
`ETIMEDOUT`. The build already retries with long timeouts and keeps downloaded
packages in a BuildKit cache, so running the same command again continues from
where it stopped:

```bash
docker compose build web
```

If downloads keep timing out, check that containers reach the registry:

```bash
docker run --rm node:22-alpine npm view pnpm@10.34.5 version
```

When they do not, route Docker Desktop through your VPN or proxy
(Settings → Resources → Proxies), or set `NPM_REGISTRY` in `.env` to an
npm-compatible mirror. The lockfile pins integrity hashes, so a mirror cannot
substitute package contents.

## Vulnerability knowledge base updater

The `vulndb` service downloads Debian and Ubuntu advisories (OSV.dev), EPSS
scores, and the CISA KEV catalog into the PostgreSQL schema `vulndb`. It is the
only container with outbound internet access (the `egress` network); it needs
HTTPS access to `osv-vulnerabilities.storage.googleapis.com`,
`epss.empiricalsecurity.com`, and `www.cisa.gov`. The first full download takes
a few minutes; after that only changes are fetched.

```bash
docker compose exec vulndb sleep-vulndb status        # freshness and last run of every source
docker compose exec vulndb sleep-vulndb status --runs 20   # recent run journal
docker compose exec vulndb sleep-vulndb sync --full   # reload everything now
docker compose logs -f vulndb
```

The updater connects to PostgreSQL as its own role `sleep_vulndb`, with the
password `VULNDB_DB_PASSWORD`. The role owns the `vulndb` schema and nothing
else: it is not a superuser and cannot read the API's tables. The one-shot
`vulndb-init` service creates or updates the role as the database owner
(`deploy/postgres/vulndb-role.sql`) on every start, before `vulndb` starts, so
the owner's password never reaches the internet-facing container. On an
existing installation it also hands over the `vulndb` tables that earlier
versions created as the owner. Changing `VULNDB_DB_PASSWORD` in `.env` takes
effect on the next `docker compose up -d`.

If the feeds are reachable only through a proxy, set `SLEEP_VULNDB_PROXY_URL`
in `.env`. `SLEEP_VULNDB_SOURCES=none` keeps the service idle, for example on a
host without internet access. A feed that is temporarily unreachable does not
make the container unhealthy; check `sleep-vulndb status` instead. All options
are listed in [`services/vulndb/README.md`](../services/vulndb/README.md).

## CVE matching

The `matcher` service (built from the API image) turns agent snapshots into
CVE findings: within about 15 seconds of a new snapshot, and for every device
after the vulnerability knowledge base changes. It needs no internet access
and no configuration beyond the database. Until `vulndb` has finished its
first full download, devices report `knowledge_base_not_ready` instead of
"no vulnerabilities".

```bash
docker compose logs -f matcher
docker compose exec matcher python -m sleep_api.matcher once   # match every device now
```

## Registering an agent

Agents authenticate with a per-device token. Create the organization (skip
this for the demo organization `org-demo`) and the device; the command prints
the agent token once, on stdout:

```bash
docker compose exec -T api python -m sleep_api.admin org create --id org-acme --name "ACME"
(umask 077; docker compose exec -T api python -m sleep_api.admin device create \
  --org org-acme --id web-01 --role "Web" > web-01.token)
```

`umask 077` keeps the token file readable by its owner only; the agent's
token file needs the same `0600` mode.

The agent sends snapshots to `https://<APP_HOST>/api/v1/agent/snapshots` with
`Authorization: Bearer <token>`. `device token` issues a new token and revokes
the previous one; `device revoke` revokes it without a replacement. Only the
SHA-256 of a token is stored, so a lost token cannot be shown again: issue a
new one.

## Analyst accounts

Analysts sign in on `/login` with an e-mail and a password. Accounts are created
on the server; the generated password is printed once:

```bash
docker compose exec api python -m sleep_api.admin org create --id org-acme --name "ACME"
docker compose exec api python -m sleep_api.admin user create \
  --org org-acme --email anna@acme.example --name "Анна" --role admin
docker compose exec api python -m sleep_api.admin user password --email anna@acme.example
docker compose exec api python -m sleep_api.admin user disable --email anna@acme.example
```

`--password-stdin` reads the password from stdin instead of generating one.
Setting a password unlocks the account and ends its sessions. When no active
account has a password, the API container says so in its log at start
(`python -m sleep_api.admin user check`).

### Upgrading from the shared basic-auth login

Earlier versions closed the whole site with one HTTP basic-auth login. The
`20261218_0008` migration keeps the existing users but gives them no
password, and Caddy no longer asks for the shared login, so after the upgrade
nobody can sign in until an operator acts:

```bash
docker compose up --build -d
docker compose exec api python -m sleep_api.admin user password --email <existing e-mail>
# or a new administrator:
docker compose exec api python -m sleep_api.admin user create --org <org> --email <e-mail> --name <name> --role admin
```

Demo data is seeded only into an empty database, so an existing demo
installation does not get the demo accounts either: create them as above or
start from a fresh volume (`docker compose down -v`). E-mails become logins
unique across organizations; the migration refuses to run, listing the
conflicts, when two users share an e-mail (ignoring case). Remove
`BASIC_AUTH_USER` and `BASIC_AUTH_HASH` from `.env`. An administrator
(`--role admin`) also manages the organization's devices, agent tokens and
accounts from the account page in the web app; an analyst only reads.

## Access boundary

The API authenticates analysts itself. A successful sign-in sets the
`sleep_session` cookie (HttpOnly, SameSite=Strict, Secure unless disabled
above); the database stores only the SHA-256 of the session token. The
organization and the role come from the session; `X-Organization-ID` is
ignored. Sessions end after 12 hours without activity
(`SLEEP_SESSION_IDLE_HOURS`), after 7 days in any case
(`SLEEP_SESSION_MAX_DAYS`), on sign-out, on a password change (other sessions)
and when the account is disabled. Passwords are hashed with argon2id, must be
at least 12 characters long, and five wrong attempts in a row (at sign-in or
when confirming the current password) lock the account for 15 minutes. A
locked account gets the same answer as a wrong password, so sign-in does not
reveal which e-mails exist. One client address may fail 20 times in 15
minutes (`SLEEP_LOGIN_MAX_FAILURES_PER_ADDRESS`) before its sign-ins are
refused with `429`; the counter lives in the API process. Ended and expired
sessions are deleted 30 days later. Requests that change something must carry
the `X-SLeep-CSRF: 1` header, which a cross-site page cannot set.

Caddy no longer puts HTTP basic authentication in front of the site: the web
app is public and shows the sign-in page. Without a session the API answers
only `/health`, `/ready`, `POST /v1/auth/login`, `POST /v1/auth/logout`
(which then does nothing), the OpenAPI description (`/docs`, `/openapi.json`;
it describes the API but gives no access to data) and the agent endpoint
below; every other route answers `401`.

`POST /api/v1/agent/snapshots` is listed by exact method and path in
`deploy/Caddyfile` with its larger body limit. Agents authenticate with their
device token; the API takes the organization from that token. A session
cookie is not accepted there.

## Current boundary

The local stack seeds a demo organization when `SLEEP_SEED_DEMO=true`. Disable
it before production deployment. Demo
seeding is disabled by default; enable it explicitly only for a local preview. The
event queue, object storage, single sign-on, and agent mTLS enrollment
belong to later backend slices. Snapshot ingestion currently shares the API
service and hostname; it can move to a separate service and hostname when mTLS
enrollment arrives.
