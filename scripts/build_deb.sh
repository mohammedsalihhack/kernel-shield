#!/usr/bin/env bash
# Builds kernelshield_<ver>_amd64.deb from the sources in this repo + packaging/.
# Requirements: Go (see go.mod), dpkg-deb. Run from anywhere.
set -euo pipefail

PKG_NAME="kernelshield"
PKG_VER="${PKG_VER:-1.1.9}"
PKG_ARCH="amd64"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$REPO_ROOT/dist"
STAGE="$REPO_ROOT/build/pkg/${PKG_NAME}_${PKG_VER}_${PKG_ARCH}"
DEB_OUT="$DIST_DIR/${PKG_NAME}_${PKG_VER}_${PKG_ARCH}.deb"

echo "[1/6] Cleaning staging directory..."
rm -rf "$STAGE"; mkdir -p "$DIST_DIR" "$(dirname "$STAGE")"
cp -a "$REPO_ROOT/packaging" "$STAGE"
mkdir -p "$STAGE/usr/share/kernelshield/migrations" "$STAGE/usr/share/applications" \
         "$STAGE/usr/share/icons/hicolor/scalable/apps"

echo "[2/6] Running tests (vet + race)..."
cd "$REPO_ROOT"
go vet ./...
go test -race -count=1 ./...

echo "[3/6] Building hardened static PIE agent..."
CGO_ENABLED=0 GOOS=linux GOARCH="$PKG_ARCH" go build -trimpath -buildmode=pie -buildvcs=false \
    -ldflags="-s -w -buildid=" -o "$STAGE/usr/bin/kernelshield-agent" ./cmd/agent

echo "[4/6] Staging migrations, desktop entry, icon..."
cp "$REPO_ROOT"/internal/storage/migrations/*.sql "$STAGE/usr/share/kernelshield/migrations/"
[ -f "$REPO_ROOT/packaging/usr/share/applications/kernelshield.desktop" ] || \
cat > "$STAGE/usr/share/applications/kernelshield.desktop" <<'DESK'
[Desktop Entry]
Type=Application
Name=KernelShield
Comment=Linux kernel security dashboard
Exec=xdg-open http://127.0.0.1:8080/
Icon=kernelshield
Terminal=false
Categories=System;Security;
DESK
[ -f "$REPO_ROOT/packaging/usr/share/icons/hicolor/scalable/apps/kernelshield.svg" ] || \
  cp "$REPO_ROOT/packaging/kernelshield.svg" "$STAGE/usr/share/icons/hicolor/scalable/apps/" 2>/dev/null || true

echo "[5/6] Metadata, permissions, checksums..."
cat > "$STAGE/DEBIAN/control" <<CTL
Package: $PKG_NAME
Version: $PKG_VER
Section: admin
Priority: optional
Architecture: $PKG_ARCH
Depends: systemd, util-linux
Recommends: postgresql, libnotify-bin, iproute2
Suggests: ethtool, curl
Maintainer: ${MAINTAINER:-Mohammed Salih <mohammedsalihhack@users.noreply.github.com>}
Description: KernelShield eBPF security observability and enforcement agent
 eBPF tracepoints, BPF LSM enforcement, XDP packet filtering, ransomware-behaviour
 detection, PSI resource guard, PostgreSQL persistence and a local web console.
 Observe mode by default. Run "sudo kernelshield-doctor" after installation.
CTL
mkdir -p "$STAGE/usr/share/doc/kernelshield"
cp "$REPO_ROOT/LICENSE" "$REPO_ROOT/NOTICE" "$REPO_ROOT/THIRD_PARTY_LICENSES.md" "$STAGE/usr/share/doc/kernelshield/"
gzip -9n -c > "$STAGE/usr/share/doc/kernelshield/changelog.Debian.gz" <<CL
kernelshield ($PKG_VER) unstable; urgency=medium

  * Agent: authenticate all API endpoints, fail-closed token, Host/Origin guard, CSP.
  * Agent: no hard-coded DB password, no root mkdir on protect-path, audit errors logged.
  * CrashGuard: sustained window, executable-path-verified allow-list, pidfd signalling.
  * Build: static PIE binary. Packaging: see packaging/ and docs.
  * License: Apache-2.0 (eBPF programs: Dual BSD/GPL). LICENSE, NOTICE and third-party licenses installed.

 -- ${MAINTAINER:-Mohammed Salih <mohammedsalihhack@users.noreply.github.com>}  $(date -R)
CL
chmod 0755 "$STAGE"/DEBIAN/{postinst,prerm,postrm} "$STAGE"/usr/sbin/* "$STAGE"/usr/bin/*
find "$STAGE" -type d -exec chmod 0755 {} +
find "$STAGE" -type f ! -perm -111 -exec chmod 0644 {} +
( cd "$STAGE" && find . -type f ! -path './DEBIAN/*' -printf '%P\n' | sort | xargs md5sum > DEBIAN/md5sums )
SZ="$(du -sk --exclude=DEBIAN "$STAGE" | cut -f1)"; sed -i "s/^Depends:/Installed-Size: $SZ\nDepends:/" "$STAGE/DEBIAN/control"

echo "[6/6] Building package..."
dpkg-deb --root-owner-group -Zxz --build "$STAGE" "$DEB_OUT"
( cd "$DIST_DIR" && sha256sum "$(basename "$DEB_OUT")" | tee SHA256SUMS )
echo "Built: $DEB_OUT"
