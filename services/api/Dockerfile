# Build from the repository root, not from services/api: the API reads the
# vulnerability knowledge base through the sleep-vulndb package, which pip
# installs from services/vulndb (see the sleep-vulndb dependency in
# pyproject.toml). Files sent to the build: Dockerfile.dockerignore.
#
#   docker build -f services/api/Dockerfile .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN groupadd --system sleep && useradd --system --gid sleep --home-dir /app sleep

# The two packages keep their places relative to each other, so the
# "{root:parent:uri}/vulndb" reference resolves to /app/services/vulndb.
COPY services/vulndb/pyproject.toml services/vulndb/README.md ./services/vulndb/
COPY services/vulndb/src ./services/vulndb/src
COPY services/api/pyproject.toml services/api/README.md services/api/alembic.ini ./services/api/
COPY services/api/src ./services/api/src
COPY services/api/migrations ./services/api/migrations
COPY services/api/docker-entrypoint.sh ./services/api/docker-entrypoint.sh
RUN pip install --no-cache-dir ./services/api
# COPY keeps host file modes. The service runs as the unprivileged "sleep"
# user, so make sure every copied file is readable regardless of how it was
# created on the host (for example with mode 600).
RUN chmod -R a+rX /app && chmod 755 ./services/api/docker-entrypoint.sh

# alembic.ini and migrations/ are looked up in the working directory.
WORKDIR /app/services/api

USER sleep

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/ready', timeout=2)" || exit 1

ENTRYPOINT ["./docker-entrypoint.sh"]
CMD ["uvicorn", "sleep_api.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*"]
