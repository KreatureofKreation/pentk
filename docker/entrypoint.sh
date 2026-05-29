#!/usr/bin/env bash
# pentk container entrypoint.
#
# Starts a local Tor SOCKS5 daemon (default proxy target for pentk) in the
# background, makes sure ~/.pentk exists on the mounted volume, then execs
# the command passed to docker run (default = `pentk serve ...`).
set -euo pipefail

# 1. Tor in the background. The Debian package's default config already
#    listens on 127.0.0.1:9050, which is what config.toml expects.
#    We run tor --runasdaemon to detach; the PID file lives under /tmp.
mkdir -p /tmp/pentk-tor
tor --runasdaemon 1 \
    --datadirectory /tmp/pentk-tor \
    --pidfile /tmp/pentk-tor/tor.pid \
    --log "notice file /tmp/pentk-tor/tor.log" \
    --socksport 9050 \
    --controlport 0 \
    --avoiddiskwrites 1

# 2. Wait briefly for the SOCKS port to bind (max ~10s).
for _ in $(seq 1 20); do
    if (echo > /dev/tcp/127.0.0.1/9050) 2>/dev/null; then
        break
    fi
    sleep 0.5
done

# 3. PENTK_HOME on the mounted volume needs to exist with the right config.
mkdir -p "${PENTK_HOME:-/data}"
if [ ! -e "${PENTK_HOME:-/data}/pentk.db" ]; then
    pentk init >/dev/null
fi

# 4. Hand off to pentk serve (or whatever was passed via CMD/args).
exec "$@"
