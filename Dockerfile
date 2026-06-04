# pentk container — built on Kali rolling because that's the only mainstream
# base where nmap, ffuf, gobuster, whatweb, subfinder, seclists, socat,
# proxychains4 AND metasploit-framework are all available from one apt repo.
#
# metasploit-framework is ~700 MB and OFF by default. Turn it on with:
#   docker compose build --build-arg INSTALL_METASPLOIT=true
# (or set INSTALL_METASPLOIT=true in .env.compose). Without it, every tool
# except msfvenom works; the msfvenom tab will report the binary missing.

FROM docker.io/kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PENTK_HOME=/data \
    PATH="/opt/pentk/.venv/bin:${PATH}"

ARG INSTALL_METASPLOIT=false

# Core toolkit deps always; metasploit only when asked.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        tini \
        tor \
        nmap \
        ffuf \
        gobuster \
        whatweb \
        subfinder \
        seclists \
        socat \
        proxychains4 \
        exploitdb \
        wafw00f \
        httpx-toolkit \
        nikto \
        nuclei \
        sqlmap \
        hydra \
        gowitness \
        chromium \
        python3 \
        python3-venv \
        python3-pip \
    && if [ "$INSTALL_METASPLOIT" = "true" ]; then \
         apt-get install -y --no-install-recommends metasploit-framework ; \
       fi \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# gau (getallurls) — not in Kali apt; pull the prebuilt release binary.
ARG GAU_VERSION=2.2.4
RUN curl -fsSL "https://github.com/lc/gau/releases/download/v${GAU_VERSION}/gau_${GAU_VERSION}_linux_amd64.tar.gz" \
        | tar -xz -C /usr/local/bin gau \
    && chmod +x /usr/local/bin/gau

# dalfox (XSS scanner) — not in Kali apt; pull the prebuilt v3 release binary.
# The v3 tarball extracts to dalfox-v<ver>-linux-x86_64/dalfox, so strip the
# leading dir. Use the glibc x86_64 build (not -musl).
ARG DALFOX_VERSION=3.0.2
RUN curl -fsSL "https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VERSION}/dalfox-v${DALFOX_VERSION}-linux-x86_64.tar.gz" \
        | tar -xz -C /usr/local/bin --strip-components=1 "dalfox-v${DALFOX_VERSION}-linux-x86_64/dalfox" \
    && chmod +x /usr/local/bin/dalfox

# Non-root user. UID/GID match the host user that owns ./data (passed by compose).
ARG PENTK_UID=1000
ARG PENTK_GID=1000
RUN groupadd --gid ${PENTK_GID} pentk \
    && useradd --uid ${PENTK_UID} --gid ${PENTK_GID} --create-home --shell /bin/bash pentk

# Build the venv and install pentk into it.
WORKDIR /opt/pentk
COPY pyproject.toml README.md ./
COPY src ./src
# tests/ ship too so `pentk test` can run the suite in-container (the [dev]
# extras include pytest). Small text files; negligible image weight.
COPY tests ./tests
RUN python3 -m venv /opt/pentk/.venv \
    && /opt/pentk/.venv/bin/pip install --upgrade pip \
    && /opt/pentk/.venv/bin/pip install -e '.[dev]' \
    && chown -R pentk:pentk /opt/pentk

COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

USER pentk
WORKDIR /home/pentk
# Pre-download nuclei templates so the first scan isn't slow / network-gated.
RUN nuclei -update-templates || true
EXPOSE 8000
VOLUME ["/data"]

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
CMD ["pentk", "serve", "--host", "0.0.0.0", "--port", "8000"]
