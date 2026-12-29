#!/usr/bin/env bash
# Puts the packages and the settings of this server in place. The automatic installation runs it.
set -euo pipefail
P="$1"; E=/etc/actiongate
role() { grep -qx "$1" "$P/roles"; }
put() { install -o "$2" -g "$2" -m "$3" "$P/$1" "$4/$1"; }
rpm -K --nosignature "$P"/*.rpm
rpm -i "$P"/actiongate*.rpm
install -m 644 "$P/ca.crt" "$P/cluster-ca.crt" $E/
if role vault; then
  rpm -i "$P"/openbao*.rpm
  install -d -o openbao -g openbao -m 700 /var/lib/openbao
  put openbao.hcl root 644 /etc/openbao
  put openbao.crt root 644 $E; put openbao.key openbao 400 $E
  put checker.crt root 644 $E; put checker.key actiongate-checker 400 $E
  put checker.json root 644 $E; put checker.env root 600 $E; put checkers root 644 $E
  # Only the first server has this one. It is needed once, and openbao-setup deletes it.
  [ ! -e "$P/openbao-token" ] || put openbao-token root 600 $E
  echo "export BAO_ADDR=$(sed -n 's/^api_addr = "\(.*\)"/\1/p' "$P/openbao.hcl") BAO_CACERT=$E/ca.crt" > /etc/profile.d/openbao.sh
  systemctl enable openbao actiongate-checker
fi
if role front; then
  put front.crt root 644 $E; put front.key actiongate-front 400 $E
  put front.json root 644 $E; put front.env root 600 $E; put front-token actiongate-front 400 $E
  systemctl enable actiongate-front
fi
while read -r r; do firewall-offline-cmd --add-rich-rule="$r"; done < "$P/firewall"
