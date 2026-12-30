# No USER here on purpose: entrypoint.py starts as root only to fix the ownership of
# DATA_DIR, then drops to APP_UID/APP_GID (and refuses to continue if it cannot).
# The hardened variant in docker-compose.example.yml skips that step by running
# directly as user 1000:1000 with a read-only root filesystem.
FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DATA_DIR=/app/data

ARG APP_UID=1000
ARG APP_GID=1000
# Export the build arguments as runtime defaults so entrypoint.py sees the same
# UID/GID as the user created below when the container starts.
ENV APP_UID=${APP_UID} \
    APP_GID=${APP_GID}

WORKDIR /app

# Pull Debian security fixes that are newer than the base image.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid ${APP_GID} appuser \
 && useradd --uid ${APP_UID} --gid appuser --no-create-home --shell /usr/sbin/nologin appuser

COPY requirements.txt .
# pip is only needed at build time; removing it also removes the copies of
# urllib3, msgpack and setuptools it vendors (flagged by Trivy).
RUN pip install --no-cache-dir -r requirements.txt \
 && pip uninstall -y pip \
 && rm -rf /usr/local/lib/python3*/ensurepip

COPY . .
RUN pybabel compile -d translations \
 && mkdir -p /app/data && chown appuser:appuser /app/data

VOLUME ["/app/data"]

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=2)" || exit 1

CMD ["python", "entrypoint.py", \
     "python", "-m", "gunicorn", \
     "--bind", "0.0.0.0:5000", \
     "--workers", "1", \
     "--threads", "8", \
     "--timeout", "30", \
     "app:app"]
