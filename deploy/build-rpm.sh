#!/usr/bin/env bash
# deploy/build-rpm.sh NODE_TAR_XZ SHASUMS256.txt OUT_DIR    Set SIGN_KEY to a GPG key name to sign the package.
set -euo pipefail
N=$(realpath "$1") SUMS=$(realpath "$2"); mkdir -p "$3"; OUT=$(realpath "$3"); cd "$(dirname "$0")/.."
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; R="$T/stage"; L="$R/usr/lib/actiongate"
(cd "$(dirname "$N")" && grep " $(basename "$N")\$" "$SUMS" | sha256sum -c --quiet)
install -d "$R/etc/actiongate" "$L" "$R/usr/libexec/actiongate" "$R/usr/bin" "$R/usr/lib/systemd/system"
tar -xJf "$N" -C "$T" --wildcards '*/bin/node'; install -m 755 "$T"/node-*/bin/node "$R/usr/libexec/actiongate/node"
cp -r src public rules package.json package-lock.json LICENSE "$L/"
(cd "$L" && npm ci --omit=dev --ignore-scripts --silent)
install -m 755 deploy/rpm/actiongate-checker.sh "$R/usr/bin/actiongate-checker"; install -m 755 deploy/rpm/actiongate-front.sh "$R/usr/bin/actiongate-front"
install -m 755 deploy/openbao-setup.sh "$R/usr/bin/actiongate-openbao-setup"; install -m 755 deploy/cutoff.sh "$R/usr/bin/actiongate-cutoff"; install -m 644 deploy/rpm/*.service "$R/usr/lib/systemd/system/"
chmod -R u=rwX,go=rX "$R"
rpmbuild -bb --quiet --target x86_64 --define "_topdir $T/rpm" --define "stage $R" --define "ver $(node -p 'require("./package.json").version')" deploy/rpm/actiongate.spec
[ -z "${SIGN_KEY:-}" ] || rpmsign --addsign --define "_gpg_name $SIGN_KEY" "$T"/rpm/RPMS/x86_64/*.rpm
cp "$T"/rpm/RPMS/x86_64/*.rpm "$OUT/"; ls "$OUT"
