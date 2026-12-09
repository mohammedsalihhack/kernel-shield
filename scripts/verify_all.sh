#!/usr/bin/env bash
set -uo pipefail

# KernelShield Automated End-to-End Verification Suite (All 5 Modules + Auth + API + DB)
API_URL="http://127.0.0.1:8080"
API_TOKEN="ks-e2e-verify-token-99"
# The package generates a random DB password (KS_DB_DSN in /etc/kernelshield/kernelshield.env).
# Export KS_DB_DSN yourself, or let this script read it with sudo.
DB_DSN="${KS_DB_DSN:-$(sudo sed -n 's/^KS_DB_DSN=//p' /etc/kernelshield/kernelshield.env 2>/dev/null)}"
AGENT_BIN="$HOME/kernel-shield/bin/agent"
AGENT_LOG="/tmp/ks_verify_agent.log"
AGENT_PID=""

PASS_COUNT=0
FAIL_COUNT=0

green() { printf "\033[32m[PASS]\033[0m %s\n" "$1"; ((PASS_COUNT++)); }
red()   { printf "\033[31m[FAIL]\033[0m %s\n" "$1"; ((FAIL_COUNT++)); }
info()  { printf "\033[36m[INFO]\033[0m %s\n" "$1"; }

cleanup() {
    info "Cleaning up test processes, sandbox files, and virtual network namespace..."
    pkill -9 -f "/tmp/ks_e2e_ransom" 2>/dev/null || true
    pkill -9 -f "ks_mem_spike_e2e" 2>/dev/null || true
    rm -rf /tmp/ks_e2e_ransom /tmp/ks_protected/e2e_test.txt /tmp/ks_blocked_bin 2>/dev/null || true

    if [[ -n "$AGENT_PID" ]] && kill -0 "$AGENT_PID" 2>/dev/null; then
        sudo kill -INT "$AGENT_PID" 2>/dev/null || true
        wait "$AGENT_PID" 2>/dev/null || true
    fi

    sudo ip netns del ks_attacker 2>/dev/null || true
    sudo ip link del ks-xdp0 2>/dev/null || true
}
trap cleanup EXIT

if [[ ! -x "$AGENT_BIN" ]]; then
    echo "Binary $AGENT_BIN not found. Build it first with: go build -o bin/agent ./cmd/agent"
    exit 1
fi

info "Caching sudo credentials..."
sudo -v

# 1. Setup isolated veth + network namespace for safe XDP testing
info "Setting up isolated veth pair (ks-xdp0 <-> ks-xdp1 in netns ks_attacker)..."
sudo ip netns del ks_attacker 2>/dev/null || true
sudo ip link del ks-xdp0 2>/dev/null || true
sudo ip netns add ks_attacker
sudo ip link add ks-xdp0 type veth peer name ks-xdp1
sudo ip link set ks-xdp1 netns ks_attacker
sudo ip addr add 10.200.1.1/24 dev ks-xdp0
sudo ip link set ks-xdp0 up
sudo ip netns exec ks_attacker ip addr add 10.200.1.2/24 dev ks-xdp1
sudo ip netns exec ks_attacker ip link set lo up
sudo ip netns exec ks_attacker ip link set ks-xdp1 up

# 2. Start KernelShield Agent in ENFORCE mode with Bearer Token Auth
info "Starting KernelShield Agent (ENFORCE mode, Bearer Auth enabled, XDP on ks-xdp0)..."
sudo KS_API_TOKEN="$API_TOKEN" "$AGENT_BIN" \
    -mode enforce \
    -xdp-iface ks-xdp0 \
    -xdp-pps 20 \
    -xdp-block-icmp \
    -mem-limit-mb 120 > "$AGENT_LOG" 2>&1 &
AGENT_PID=$!

for i in {1..20}; do
    if curl -fsS "$API_URL/api/v1/health" >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done

if curl -fsS "$API_URL/api/v1/health" | grep -q '"auth_required":true'; then
    green "REST API reachable at $API_URL with Bearer token auth enabled"
else
    red "REST API failed to start or auth_required=false (check $AGENT_LOG)"
    cat "$AGENT_LOG"
    exit 1
fi

# 3. Test Module 1 + Correlation (Reverse Shell Kill-Chain: CORR-001)
info "Testing Module 1 & Correlation (Reverse Shell Kill-Chain: CORR-001)..."
python3 -c '
import socket, subprocess
s = socket.socket()
s.settimeout(0.1)
try:
    s.connect(("127.0.0.1", 4444))
except Exception:
    pass
s.close()
subprocess.run(["/bin/bash", "-c", "true"])
'
sleep 1

# 4. Test Module 4 (BPF LSM Synchronous Enforcement: -EPERM)
info "Testing Module 4 (BPF LSM Synchronous -EPERM Enforcement: LSM-001)..."
if echo "blocked" > /tmp/ks_protected/e2e_test.txt 2>/dev/null; then
    red "BPF LSM failed to block write to /tmp/ks_protected/e2e_test.txt"
else
    green "BPF LSM synchronously blocked write to /tmp/ks_protected (-EPERM)"
fi

cp /bin/true /tmp/ks_blocked_bin
if /tmp/ks_blocked_bin 2>/dev/null; then
    red "BPF LSM failed to block execution of /tmp/ks_blocked_bin"
else
    green "BPF LSM synchronously blocked execution of ks_blocked_bin (-EPERM)"
fi
sleep 1

# 5. Test Module 2 (Ransomware Multi-Directory Spread + Kernel Write Quarantine: CORR-003)
info "Testing Module 2 (Ransomware Burst + Kernel Write Quarantine: CORR-003)..."
mkdir -p /tmp/ks_e2e_ransom/{d1,d2,d3}
python3 -c '
import os, time
dirs = ["/tmp/ks_e2e_ransom/d1", "/tmp/ks_e2e_ransom/d2", "/tmp/ks_e2e_ransom/d3"]
for i in range(20):
    p = f"{dirs[i % 3]}/file_{i}.txt"
    with open(p, "w") as f:
        f.write("encrypted_sim\n")
    os.rename(p, p + ".locked")
    time.sleep(0.03)
' &
RANSOM_PID=$!
sleep 1.5
RANSOM_STATE=$(ps -o state= -p "$RANSOM_PID" 2>/dev/null | tr -d ' ' || echo "GONE")
if [[ "$RANSOM_STATE" == "T" ]]; then
    green "Ransomware simulator (PID=$RANSOM_PID) quarantined and frozen (state=T / SIGSTOP)"
else
    red "Ransomware simulator (PID=$RANSOM_PID) was not frozen (state=$RANSOM_STATE)"
fi
kill -9 "$RANSOM_PID" 2>/dev/null || true

# 6. Test Module 3 (XDP ICMP Filter + UDP DDoS Flood Rate-Limiter)
info "Testing Module 3 (XDP Protocol Drop + PPS Flood Rate-Limiter: XDP-002 / XDP-003)..."
if sudo ip netns exec ks_attacker ping -c 2 -W 1 10.200.1.1 >/dev/null 2>&1; then
    red "XDP failed to drop ICMP packets on ks-xdp0"
else
    green "XDP dropped ICMP packets at driver level (100% packet loss)"
fi

sudo ip netns exec ks_attacker python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(100):
    s.sendto(b"xdp_flood", ("10.200.1.1", 9999))
'
sleep 1

# 7. Test Module 5 (CrashGuard Memory Spike Detection + Reversible SIGSTOP)
info "Testing Module 5 (CrashGuard Memory Spike Containment: SYS-002)..."
python3 -c '
import time
tag = "ks_mem_spike_e2e"
buf = bytearray(170 * 1024 * 1024)
for i in range(0, len(buf), 4096):
    buf[i] = 1
time.sleep(10)
' &
MEM_PID=$!
sleep 2.2
MEM_STATE=$(ps -o state= -p "$MEM_PID" 2>/dev/null | tr -d ' ' || echo "GONE")
if [[ "$MEM_STATE" == "T" ]]; then
    green "Memory spike process (PID=$MEM_PID) proactively frozen by CrashGuard (state=T / SIGSTOP)"
else
    red "Memory spike process (PID=$MEM_PID) was not frozen (state=$MEM_STATE)"
fi
kill -9 "$MEM_PID" 2>/dev/null || true

# 8. Verify API Bearer Auth, Guardrails & Live Mode Switching
info "Testing REST API Bearer Authentication & Policy Guardrails..."
UNAUTH_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$API_URL/api/v1/mode" \
    -H "Content-Type: application/json" -d '{"mode":"observe"}')
if [[ "$UNAUTH_CODE" == "401" ]]; then
    green "API rejected unauthenticated POST /api/v1/mode (HTTP 401)"
else
    red "API expected HTTP 401 without Bearer token, got $UNAUTH_CODE"
fi

HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$API_URL/api/v1/policies/block-exec" \
    -H "Authorization: Bearer $API_TOKEN" \
    -H "Content-Type: application/json" -d '{"name":"bash"}')
if [[ "$HTTP_CODE" == "400" ]]; then
    green "API policy guardrail rejected blocking critical binary 'bash' (HTTP 400)"
else
    red "API policy guardrail expected HTTP 400 for 'bash', got $HTTP_CODE"
fi

MODE_RESP=$(curl -fsS -X POST "$API_URL/api/v1/mode" \
    -H "Authorization: Bearer $API_TOKEN" \
    -H "Content-Type: application/json" -d '{"mode":"observe"}')
if echo "$MODE_RESP" | grep -q '"mode":"observe"'; then
    green "Authenticated API mode toggle succeeded (switched back to OBSERVE)"
else
    red "Authenticated API mode toggle failed: $MODE_RESP"
fi

sleep 1.5

# 9. Verify Alerts in REST API & PostgreSQL
info "Verifying generated alerts in REST API and PostgreSQL..."
ALERTS_JSON=$(curl -fsS -H "Authorization: Bearer $API_TOKEN" "$API_URL/api/v1/alerts")

for RULE in CORR-001 LSM-001 CORR-003 XDP-002 XDP-003 SYS-002; do
    if echo "$ALERTS_JSON" | grep -q "\"rule_id\":\"$RULE\""; then
        green "Verified alert $RULE in REST API /api/v1/alerts"
    else
        red "Missing expected alert $RULE in REST API"
    fi
done

if command -v psql >/dev/null 2>&1; then
    DB_ALERTS=$(psql "$DB_DSN" -tAc "SELECT COUNT(*) FROM alerts;" 2>/dev/null || echo "0")
    DB_AUDITS=$(psql "$DB_DSN" -tAc "SELECT COUNT(*) FROM audit_logs;" 2>/dev/null || echo "0")
    if [[ "$DB_ALERTS" -gt 0 && "$DB_AUDITS" -gt 0 ]]; then
        green "PostgreSQL verified: alerts=$DB_ALERTS rows, audit_logs=$DB_AUDITS rows"
    else
        red "PostgreSQL count check failed (alerts=$DB_ALERTS, audit_logs=$DB_AUDITS)"
    fi
fi

echo "------------------------------------------------------------------"
printf "Verification Summary: \033[32m%d PASSED\033[0m, \033[31m%d FAILED\033[0m\n" "$PASS_COUNT" "$FAIL_COUNT"
echo "------------------------------------------------------------------"

[[ "$FAIL_COUNT" -eq 0 ]]
