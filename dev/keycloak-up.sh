#!/usr/bin/env bash
# Starts a throw-away Keycloak on 127.0.0.1:8080 that believes it lives at the facade's address.
# Usage: dev/keycloak-up.sh /path/to/keycloak-dir     (development only: dev mode, admin/admin)
set -euo pipefail
KC="$1"
export KC_BOOTSTRAP_ADMIN_USERNAME=admin KC_BOOTSTRAP_ADMIN_PASSWORD=admin
exec "$KC/bin/kc.sh" start-dev --http-host 127.0.0.1 --http-port 8080 --hostname "${FACADE_URL:-http://localhost:4000}" --hostname-backchannel-dynamic true
