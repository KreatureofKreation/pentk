# Multi-stage build: install build deps, then copy into a slim runtime image.
# Total runtime image weighs ~1.1 GB because metasploit-framework is huge —
# remove that line if you don't need msfvenom.

# --- builder ----------------------------------------------------------------
FROM python:3.11-slim-bookworm AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        libxml2-dev libxslt-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip wheel --wheel-dir /wheels '.[dev]'

# --- runtime ----------------------------------------------------------------
FROM python:3.11-slim-bookworm AS runtime

ENV PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PENTK_HOME=/data \
    PATH="/opt/pentk/.venv/bin:${PATH}"

# Toolkit binaries. metasploit-framework alone is ~700 MB — drop it from this
# list if you don't need msfvenom inside the container.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        tini \
        tor \
        nmap \
        ffuf \
        gobuster \
        whatweb \
        socat \
        proxychains4 \
        metasploit-framework \
    && rm -rf /var/lib/apt/lists/*

# Non-root user. UID 1000 matches the common host UID so volume-mounted
# /data is owned by the host user. Override with --build-arg PENTK_UID=N.
ARG PENTK_UID=1000
ARG PENTK_GID=1000
RUN groupadd --gid ${PENTK_GID} pentk \
    && useradd --uid ${PENTK_UID} --gid ${PENTK_GID} --create-home --shell /bin/bash pentk

# Install pentk into a venv owned by the pentk user.
COPY --from=builder /wheels /wheels
RUN python -m venv /opt/pentk/.venv \
    && /opt/pentk/.venv/bin/pip install --no-index --find-links=/wheels pentk[dev] \
    && rm -rf /wheels \
    && chown -R pentk:pentk /opt/pentk

COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

USER pentk
WORKDIR /home/pentk
EXPOSE 8000
VOLUME ["/data"]

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
CMD ["pentk", "serve", "--host", "0.0.0.0", "--port", "8000"]
