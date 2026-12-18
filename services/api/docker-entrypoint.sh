#!/bin/sh
set -eu

alembic upgrade head

if [ "${SLEEP_SEED_DEMO:-false}" = "true" ]; then
    python -m sleep_api.seed
fi

# After the move from the shared basic-auth login to accounts, an existing
# database has users without passwords: say so in the log instead of leaving
# everyone at the sign-in page without a hint.
python -m sleep_api.admin user check || true

exec "$@"
