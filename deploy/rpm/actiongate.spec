# Built by deploy/build-rpm.sh. Brings its own Node.js, taken from nodejs.org and checked against its list of checksums.
%global debug_package %{nil}
%global __strip /bin/true
%global __requires_exclude_from ^/usr/lib/actiongate/.*$
Name: actiongate
Version: %{ver}
Release: 1
Summary: Holds critical admin actions until the right people sign them
License: GPLv3+
BuildArch: x86_64
AutoReqProv: no
Requires: util-linux shadow-utils systemd
%description
The front and the checker of ActionGate. Which of the two runs depends on the settings of the server.
%install
cp -a %{stage}/. %{buildroot}/
%pre
for u in actiongate-checker actiongate-front; do getent passwd $u >/dev/null || useradd --system --user-group --no-create-home --home-dir / --shell /sbin/nologin $u; done
%post
systemctl daemon-reload >/dev/null 2>&1 || :
%preun
[ $1 -gt 0 ] || systemctl disable --now actiongate-checker actiongate-front >/dev/null 2>&1 || :
%postun
[ $1 -eq 0 ] || systemctl try-restart actiongate-checker actiongate-front >/dev/null 2>&1 || :
%files
%defattr(-,root,root,-)
%dir /etc/actiongate
/usr/lib/actiongate
/usr/libexec/actiongate
/usr/bin/actiongate-checker
/usr/bin/actiongate-front
/usr/bin/actiongate-openbao-setup
/usr/bin/actiongate-cutoff
/usr/lib/systemd/system/actiongate-checker.service
/usr/lib/systemd/system/actiongate-front.service
