#!/usr/bin/env bash
set -euo pipefail

PKG_NAME="kernelshield"
PKG_VER="1.0.0"
PKG_ARCH="amd64"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$REPO_ROOT/dist"
STAGE_DIR="$REPO_ROOT/build/pkg/${PKG_NAME}_${PKG_VER}_${PKG_ARCH}"
DEB_OUT="$DIST_DIR/${PKG_NAME}_${PKG_VER}_${PKG_ARCH}.deb"

echo "[1/5] Cleaning previous staging directory..."
rm -rf "$STAGE_DIR"
mkdir -p \
    "$STAGE_DIR/DEBIAN" \
    "$STAGE_DIR/usr/bin" \
    "$STAGE_DIR/lib/systemd/system" \
    "$STAGE_DIR/usr/share/applications" \
    "$STAGE_DIR/usr/share/icons/hicolor/scalable/apps" \
    "$STAGE_DIR/usr/share/kernelshield/migrations" \
    "$DIST_DIR"

echo "[2/5] Building KernelShield agent binary..."
cd "$REPO_ROOT"
CGO_ENABLED=0 GOOS=linux GOARCH="$PKG_ARCH" go build -trimpath -ldflags="-s -w" -o "$STAGE_DIR/usr/bin/kernelshield-agent" ./cmd/agent
chmod 0755 "$STAGE_DIR/usr/bin/kernelshield-agent"

echo "[3/5] Staging systemd service, desktop launcher, icon, and SQL migrations..."
cp "$REPO_ROOT/internal/storage/migrations/001_init.sql" "$STAGE_DIR/usr/share/kernelshield/migrations/001_init.sql"
chmod 0644 "$STAGE_DIR/usr/share/kernelshield/migrations/001_init.sql"

cat << 'UNIT' > "$STAGE_DIR/lib/systemd/system/kernelshield.service"
[Unit]
Description=KernelShield eBPF Security Observability & Enforcement Agent
After=network-online.target postgresql.service
Wants=network-online.target postgresql.service

[Service]
Type=simple
User=root
Group=root
EnvironmentFile=/etc/kernelshield/kernelshield.env
ExecStartPre=-/usr/bin/ip link add ks-xdp0 type veth peer name ks-xdp1
ExecStartPre=-/usr/bin/ip addr add 10.200.1.1/24 dev ks-xdp0
ExecStartPre=-/usr/bin/ip link set ks-xdp0 up
ExecStartPre=-/usr/bin/ip link set ks-xdp1 up
ExecStart=/usr/bin/kernelshield-agent -mode ${KS_MODE} -api-addr ${KS_API_ADDR} -xdp-iface ${KS_XDP_IFACE} -mem-limit-mb ${KS_MEM_LIMIT_MB}
Restart=on-failure
RestartSec=5s
KillSignal=SIGINT
TimeoutStopSec=15s

LimitMEMLOCK=infinity
LimitNOFILE=65536

StandardOutput=journal
StandardError=journal
SyslogIdentifier=kernelshield

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 "$STAGE_DIR/lib/systemd/system/kernelshield.service"

cat << 'ICON' > "$STAGE_DIR/usr/share/icons/hicolor/scalable/apps/kernelshield.svg"
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0f172a"/>
      <stop offset="100%" stop-color="#0284c7"/>
    </linearGradient>
    <linearGradient id="shield" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="100%" stop-color="#10b981"/>
    </linearGradient>
  </defs>
  <rect width="128" height="128" rx="26" fill="url(#bg)"/>
  <path d="M64 20 L100 34 V62 C100 86 84 102 64 110 C44 102 28 86 28 62 V34 Z" fill="none" stroke="url(#shield)" stroke-width="7"/>
  <path d="M49 65 L60 76 L81 52" fill="none" stroke="#f8fafc" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
ICON
chmod 0644 "$STAGE_DIR/usr/share/icons/hicolor/scalable/apps/kernelshield.svg"

cat << 'DESKTOP' > "$STAGE_DIR/usr/share/applications/kernelshield.desktop"
[Desktop Entry]
Version=1.0
Type=Application
Name=KernelShield SOC Console
GenericName=eBPF Endpoint Detection & Response
Comment=Open KernelShield eBPF Security & EDR Web Dashboard
Exec=xdg-open http://127.0.0.1:8080/
Icon=kernelshield
Terminal=false
Categories=System;Security;Monitor;
Keywords=ebpf;security;edr;firewall;kernel;
StartupNotify=true
DESKTOP
chmod 0644 "$STAGE_DIR/usr/share/applications/kernelshield.desktop"

echo "[4/5] Writing DEBIAN control and lifecycle maintainer scripts..."
INSTALLED_KB=$(du -sk "$STAGE_DIR/usr" "$STAGE_DIR/lib" | awk '{sum+=$1} END {print sum}')

cat << CTRL > "$STAGE_DIR/DEBIAN/control"
Package: ${PKG_NAME}
Version: ${PKG_VER}
Section: admin
Priority: optional
Architecture: ${PKG_ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: Mohammed Salih <salih@kernelshield.local>
Recommends: postgresql, libnotify-bin, iproute2
Description: KernelShield eBPF Security Observability and Enforcement Agent
 Unified Linux kernel security suite combining eBPF Tracepoints, BPF LSM
 synchronous enforcement, XDP DDoS packet filtering, ransomware containment,
 PSI resource pressure guard, PostgreSQL persistence, and an embedded SOC UI.
CTRL

cat << 'POSTINST' > "$STAGE_DIR/DEBIAN/postinst"
#!/usr/bin/env bash
set -e

ENV_DIR="/etc/kernelshield"
ENV_FILE="$ENV_DIR/kernelshield.env"
MIGRATION_SQL="/usr/share/kernelshield/migrations/001_init.sql"

install -d -m 0700 "$ENV_DIR"
if [ ! -f "$ENV_FILE" ]; then
    TOKEN=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
    cat << ENVEOF > "$ENV_FILE"
KS_MODE=observe
KS_API_ADDR=127.0.0.1:8080
KS_XDP_IFACE=ks-xdp0
KS_DB_DSN=postgres://kernelshield_app:ks_local_dev_pass@127.0.0.1:5432/kernelshield?sslmode=disable
KS_MEM_LIMIT_MB=400
KS_API_TOKEN=${TOKEN}
ENVEOF
    chmod 0600 "$ENV_FILE"
fi

if command -v psql >/dev/null 2>&1 && systemctl is-active --quiet postgresql; then
    su - postgres -c "psql -v ON_ERROR_STOP=0" << 'SQLEOF' >/dev/null 2>&1 || true
ALTER DATABASE template1 REFRESH COLLATION VERSION;
ALTER DATABASE postgres REFRESH COLLATION VERSION;
DO $$
BEGIN
   IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'kernelshield_app') THEN
      CREATE ROLE kernelshield_app LOGIN PASSWORD 'ks_local_dev_pass';
   END IF;
END
$$;
SELECT 'CREATE DATABASE kernelshield OWNER postgres'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'kernelshield')\gexec
GRANT CONNECT ON DATABASE kernelshield TO kernelshield_app;
SQLEOF

    if [ -f "$MIGRATION_SQL" ]; then
        cat "$MIGRATION_SQL" | su - postgres -c "psql -d kernelshield" >/dev/null 2>&1 || true
    fi

    su - postgres -c "psql -d kernelshield" << 'GRANTEOF' >/dev/null 2>&1 || true
GRANT USAGE ON SCHEMA public TO kernelshield_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO kernelshield_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO kernelshield_app;
GRANTEOF
else
    echo "[KernelShield] PostgreSQL service not active; agent will run with in-memory fallback until PostgreSQL is started."
fi

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable kernelshield.service >/dev/null 2>&1 || true
    systemctl restart kernelshield.service
fi

echo "=================================================================="
echo " KernelShield ${PKG_VER} installed and running."
echo " Web SOC Console : http://127.0.0.1:8080/"
echo " API Token File  : /etc/kernelshield/kernelshield.env"
echo " Service Status  : sudo systemctl status kernelshield"
echo "=================================================================="
exit 0
POSTINST
chmod 0755 "$STAGE_DIR/DEBIAN/postinst"

cat << 'PRERM' > "$STAGE_DIR/DEBIAN/prerm"
#!/usr/bin/env bash
set -e

if [ "$1" = "remove" ] || [ "$1" = "deconfigure" ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl stop kernelshield.service >/dev/null 2>&1 || true
        systemctl disable kernelshield.service >/dev/null 2>&1 || true
    fi
fi
exit 0
PRERM
chmod 0755 "$STAGE_DIR/DEBIAN/prerm"

cat << 'POSTRM' > "$STAGE_DIR/DEBIAN/postrm"
#!/usr/bin/env bash
set -e

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

if [ "$1" = "purge" ]; then
    rm -rf /etc/kernelshield /run/kernelshield.token
    ip link del ks-xdp0 >/dev/null 2>&1 || true
fi
exit 0
POSTRM
chmod 0755 "$STAGE_DIR/DEBIAN/postrm"

echo "[5/5] Building Debian package (.deb)..."
dpkg-deb --build --root-owner-group "$STAGE_DIR" "$DEB_OUT"

echo "------------------------------------------------------------------"
echo "Standalone Debian package built successfully:"
ls -lh "$DEB_OUT"
dpkg-deb --info "$DEB_OUT"
echo "------------------------------------------------------------------"
