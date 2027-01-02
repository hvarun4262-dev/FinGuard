FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv/finguard-agent

# Create a dedicated non-root system user/group with no home directory or login shell.
RUN groupadd --system --gid 10001 finguard \
    && useradd --system --uid 10001 --gid finguard --no-create-home --shell /usr/sbin/nologin finguard

# Copy only Agent Service package metadata and application source.
# Never copy .env files, Bank Service credentials, database URLs, or signing keys.
COPY pyproject.toml ./
COPY app ./app

RUN pip install --no-cache-dir . \
    && mkdir -p /var/lib/finguard-agent \
    && chown -R finguard:finguard /srv/finguard-agent /var/lib/finguard-agent \
    && chmod 0700 /var/lib/finguard-agent

USER finguard

EXPOSE 8001

HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8001/health', timeout=3).read()"]

CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8001"]
