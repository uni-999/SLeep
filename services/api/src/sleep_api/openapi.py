"""Write the API's OpenAPI schema, the source of the web app's TypeScript types.

    python -m sleep_api.openapi > openapi.json        # from services/api

The schema is committed as services/api/openapi.json; a test fails when it no
longer matches the code, and apps/web generates lib/api/schema.d.ts from it
(``pnpm gen:api``). Run both after changing models.py or main.py.
"""

import json
import sys
from typing import Any

from .main import app


def schema() -> dict[str, Any]:
    # Deployment-independent: no "servers" entry for the /api root path.
    return dict(app.openapi())


def render() -> str:
    return json.dumps(schema(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def main() -> None:
    sys.stdout.write(render())


if __name__ == "__main__":
    main()
