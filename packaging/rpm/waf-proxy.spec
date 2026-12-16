# WAF Reverse Proxy enterprise RHEL-family binary package.
# Build with packaging/rpm/build-rpm.sh; do not invoke this spec directly because
# the wrapper binds the package to BUILD_PROVENANCE.json / BUILD_SHA256SUMS.txt.

%global debug_package %{nil}
%global _build_id_links none
%global __os_install_post %{nil}

Name:           waf-proxy
Version:        %{waf_version}
Release:        %{waf_release}
Summary:        Coraza reverse-proxy WAF with enterprise operations tooling
License:        Proprietary
URL:            https://example.invalid/waf-proxy
Source0:        waf-proxy-payload.tar
ExclusiveArch:  x86_64 aarch64

Requires:       openssl
Requires:       ca-certificates
Requires:       systemd
Requires:       python3
Requires(pre):  shadow-utils
Requires(pre):  systemd
Requires(pre):  python3
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
%{?waf_extra_requires:Requires: %{waf_extra_requires}}

%description
Multi-site reverse-proxy WAF using Coraza and OWASP CRS. The package installs
prebuilt runtime binaries, CLI tooling, hardened systemd units and local
configuration skeletons. OWASP CRS content is intentionally not downloaded or
bundled by RPM scriptlets; provision an approved CRS explicitly before first
service start.

%prep
rm -rf payload
mkdir -p payload
tar -xf %{SOURCE0} -C payload

%build
# Binary-only package: compilation happens on the qualified release host before
# rpmbuild and is bound to this package by provenance/checksum evidence.
:

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}
cp -a payload/rootfs/. %{buildroot}/

%pre
for path in /etc/waf /etc/waf/certs /etc/waf/crs /var/lib/waf-proxy /var/log/waf; do
  if [ -L "$path" ] || { [ -e "$path" ] && [ ! -d "$path" ]; }; then
    echo 'waf-proxy: unsafe state directory refused' >&2; exit 1
  fi
done
for path in /etc/waf/config.json /etc/waf/coraza.conf /etc/waf/waf-proxy.env /etc/waf/waf-tls-frontend.env /var/log/waf/audit.log; do
  if [ -L "$path" ] || { [ -e "$path" ] && { [ ! -f "$path" ] || [ "$(stat -c %%h "$path")" != 1 ]; }; }; then
    echo 'waf-proxy: unsafe state file refused' >&2; exit 1
  fi
done
for path in /usr/local/bin/waf-proxy /usr/local/bin/wafctl /usr/local/bin/waf-tlsfront /etc/systemd/system/waf-proxy.service /etc/systemd/system/waf-tls-frontend.service; do
  if [ -e "$path" ] || [ -L "$path" ]; then
    echo 'waf-proxy: mixed source/package installation refused' >&2; exit 1
  fi
done
if [ "$1" -gt 1 ] || [ -e /etc/waf ] || [ -e /var/lib/waf-proxy ] || [ -e /var/lib/waf-maintenance/package-replacement-incomplete.json ] || [ -L /var/lib/waf-maintenance/package-replacement-incomplete.json ]; then
    # WAF_MANAGED_PACKAGE_ADMISSION_V1
    /usr/bin/python3 -I -c '
import fcntl, hmac, json, os, re, stat, sys
try:
    home=sys.argv[1]
    s=os.lstat(home)
    if os.path.realpath(home)!=home or not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or stat.S_IMODE(s.st_mode)!=0o700: raise ValueError()
    def private_file(name):
        fd=os.open(home+"/"+name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=0 or stat.S_IMODE(s.st_mode)!=0o600: os.close(fd); raise ValueError()
        return fd,s
    fd,s=private_file("package-replacement-incomplete.json")
    with os.fdopen(fd,"rb") as f:
        if s.st_size>131072: raise ValueError()
        intent=json.load(f)
    token=os.environ.get("WAF_PACKAGE_TRANSACTION","")
    if intent.get("schema")!=1 or intent.get("format")!=sys.argv[2] or intent.get("activation")!="NOT_RUN" or not re.fullmatch("[0-9a-f]{64}",token) or not hmac.compare_digest(intent.get("token",""),token): raise ValueError()
    fd,s=private_file("maintenance.lock")
    try:
        try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: pass
        else: raise ValueError()
    finally: os.close(fd)
except Exception:
    sys.exit("waf-proxy: managed offline package admission required")
' /var/lib/waf-maintenance rpm || exit 1
  for unit in waf-proxy.service waf-tls-frontend.service; do
    state=$(systemctl show --property=ActiveState --value "$unit") || exit 1
    [ "$state" = inactive ] || { echo 'waf-proxy: offline fenced maintenance required before package replacement' >&2; exit 1; }
  done
fi
getent group waf >/dev/null 2>&1 || groupadd --system waf >/dev/null 2>&1 || exit 1
id waf >/dev/null 2>&1 || useradd --system --gid waf --home-dir /nonexistent --shell /sbin/nologin --comment 'WAF Reverse Proxy service account' waf >/dev/null 2>&1 || exit 1
exit 0

%post
%if 0%{?waf_qualification_fail_post}
echo 'waf-proxy qualification: intentional RPM %post failure' >&2
exit 42
%endif
install -d -o root -g waf -m 0770 /etc/waf
install -d -o root -g waf -m 0750 /etc/waf/certs /etc/waf/crs
install -d -o waf -g waf -m 0750 /var/lib/waf-proxy /var/log/waf
[ -e /var/log/waf/audit.log ] || install -o waf -g waf -m 0640 /dev/null /var/log/waf/audit.log

if [ -e /etc/waf/config.json ]; then chown waf:waf /etc/waf/config.json; chmod 0600 /etc/waf/config.json; fi
if [ -e /etc/waf/coraza.conf ]; then chown root:waf /etc/waf/coraza.conf; chmod 0640 /etc/waf/coraza.conf; fi
if [ -e /etc/waf/waf-tls-frontend.env ]; then chown root:root /etc/waf/waf-tls-frontend.env; chmod 0644 /etc/waf/waf-tls-frontend.env; fi

# Create the break-glass admin credential only once. Upgrades preserve the
# existing file and never print the token into RPM/DNF logs.
if [ ! -e /etc/waf/waf-proxy.env ]; then
  umask 077
  token="$(openssl rand -hex 24)" || exit 1
  {
    echo '# waf-proxy environment. Keep 0600 — this is a break-glass admin credential.'
    printf 'WAF_ADMIN_TOKEN=%s\n' "$token"
  } > /etc/waf/waf-proxy.env
  chown root:root /etc/waf/waf-proxy.env
  chmod 0600 /etc/waf/waf-proxy.env
  echo 'waf-proxy: created initial admin token in /etc/waf/waf-proxy.env (value not printed)'
else
  chown root:root /etc/waf/waf-proxy.env
  chmod 0600 /etc/waf/waf-proxy.env
  echo 'waf-proxy: preserved existing /etc/waf/waf-proxy.env'
fi

if command -v systemctl >/dev/null 2>&1; then
  # No implicit service activation; operator verifies data/schema and units first.
  systemctl daemon-reload >/dev/null 2>&1 || exit 1
fi

if [ ! -s /etc/waf/crs/crs-setup.conf ]; then
  echo 'waf-proxy: OWASP CRS is not provisioned; service was not auto-started on fresh install.'
  echo 'waf-proxy: see /usr/share/doc/waf-proxy/CRS-PROVISIONING.md before systemctl enable --now waf-proxy.'
fi
exit 0

%preun
# $1 == 0 on final erase; $1 >= 1 on upgrade/replacement.
if [ "$1" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
  systemctl stop waf-tls-frontend.service >/dev/null 2>&1 || :
  systemctl stop waf-proxy.service >/dev/null 2>&1 || :
fi
exit 0

%postun
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || :
fi
if [ "$1" -eq 0 ]; then
  echo 'waf-proxy: preserved /etc/waf/waf-proxy.env, /var/lib/waf-proxy and operator-managed /etc/waf/{certs,crs}'
fi
exit 0

%files
%dir %attr(0770,root,waf) /etc/waf
%dir %attr(0750,root,waf) /etc/waf/certs
%dir %attr(0750,root,waf) /etc/waf/crs
%config(noreplace) %attr(0600,waf,waf) /etc/waf/config.json
%config(noreplace) %attr(0640,root,waf) /etc/waf/coraza.conf
%config(noreplace) %attr(0644,root,root) /etc/waf/waf-tls-frontend.env
/usr/bin/waf-proxy
/usr/bin/wafctl
/usr/bin/waf-tlsfront
/usr/sbin/waf-doctor
/usr/sbin/waf-offline-maintenance
/usr/sbin/waf-setup-interfaces
/usr/lib/systemd/system/waf-proxy.service
/usr/lib/systemd/system/waf-tls-frontend.service
/usr/share/doc/waf-proxy/README.md
/usr/share/doc/waf-proxy/INSTALL.md
/usr/share/doc/waf-proxy/E07.2_R1_OFFLINE_LIFECYCLE_AND_RECOVERY.md
/usr/share/doc/waf-proxy/E07.2_IMPLEMENTATION_FIRST.md
/usr/share/doc/waf-proxy/CRS-PROVISIONING.md
/usr/share/doc/waf-proxy/SELINUX.md
/usr/share/doc/waf-proxy/BUILD_PROVENANCE.json
/usr/share/doc/waf-proxy/BUILD_SHA256SUMS.txt
/usr/share/doc/waf-proxy/PACKAGE_BUILD.json
%dir %attr(0750,waf,waf) /var/lib/waf-proxy
%dir %attr(0750,waf,waf) /var/log/waf
%ghost %attr(0640,waf,waf) /var/log/waf/audit.log

%changelog
* Wed Sep 16 2026 WAF Reverse Proxy Project <noreply@example.invalid> - %{waf_version}-%{waf_release}
- Enterprise Linux Distribution Packaging Slice B
