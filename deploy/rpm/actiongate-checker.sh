#!/bin/sh
# actiongate-checker proposals | approvers | revoke "Name" | verify-record < record.jsonl
[ "$(id -u)" = 0 ] || { echo "run this with sudo" >&2; exit 1; }
[ $# -gt 0 ] || { echo 'usage: actiongate-checker proposals | approvers | revoke "Name" | verify-record' >&2; exit 2; }
set -a; . /etc/actiongate/checker.env; set +a
export CHECKER_CONFIG=/etc/actiongate/checker.json NODE_NO_WARNINGS=1; cd /
exec runuser -u actiongate-checker -- /usr/libexec/actiongate/node /usr/lib/actiongate/src/checker-main.ts "$@"
