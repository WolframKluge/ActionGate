#!/usr/bin/env bash
# Cuts off a checker server that somebody else may control. Run on a healthy server, with BAO_TOKEN from "bao operator generate-root".
#   actiongate-cutoff NAME
# Afterwards: take the server off the network, delete and re-create the account "actiongate" in the cluster
# (its short-lived logins stay valid for up to 10 minutes otherwise), and set the server up again with new certificates.
set -euo pipefail
N="$1"
bao delete "auth/cert/certs/checker-$N"
# Ends every checker's session. The healthy ones sign in again by themselves; this one cannot.
bao lease revoke -prefix auth/cert/login
bao operator raft remove-peer "$N"
echo "$N is cut off."
