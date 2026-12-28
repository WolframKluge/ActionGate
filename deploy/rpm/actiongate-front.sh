#!/bin/sh
# Manage the front: actiongate-front invite "Name" requester,approver | revoke "Name" | verify-audit
[ "$(id -u)" = 0 ] || { echo "run this with sudo" >&2; exit 1; }
set -a; . /etc/actiongate/front.env; set +a
export GATE_CONFIG=/etc/actiongate/front.json NODE_NO_WARNINGS=1; cd /
exec runuser -u actiongate-front -- /usr/libexec/actiongate/node /usr/lib/actiongate/src/cli.ts "$@"
