#!/usr/bin/env python3
"""
KernelShield Live Purple-Team & API Security Validation Suite
Tests all 5 active kernel/userspace modules + Bearer Auth + Containment Rollback
against the running systemd service on 127.0.0.1:8080.
"""

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

API_URL = "http://127.0.0.1:8080"
ENV_FILE = "/etc/kernelshield/kernelshield.env"

PASSED = 0
FAILED = 0


def log_pass(msg: str) -> None:
    global PASSED
    PASSED += 1
    print(f"\033[32m[PASS]\033[0m {msg}")


def log_fail(msg: str) -> None:
    global FAILED
    FAILED += 1
    print(f"\033[31m[FAIL]\033[0m {msg}")


def log_info(msg: str) -> None:
    print(f"\033[36m[INFO]\033[0m {msg}")


def load_token() -> str:
    if os.environ.get("KS_API_TOKEN"):
        return os.environ["KS_API_TOKEN"].strip()
    if os.path.exists(ENV_FILE):
        with open(ENV_FILE, "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("KS_API_TOKEN="):
                    return line.split("=", 1)[1].strip()
    raise RuntimeError("KS_API_TOKEN not found. Run with sudo or set KS_API_TOKEN.")


def api_request(method: str, path: str, body: dict | None = None, token: str | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{API_URL}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return e.code, parsed


def proc_state(pid: int) -> str:
    stat_path = f"/proc/{pid}/stat"
    if not os.path.exists(stat_path):
        return "GONE"
    try:
        with open(stat_path, "r", encoding="utf-8") as f:
            content = f.read()
        after_comm = content.rsplit(")", 1)[1].strip().split()
        return after_comm[0]
    except Exception:
        return "UNKNOWN"


def main() -> int:
    if os.geteuid() != 0:
        print("Please run with sudo so the test suite can read /etc/kernelshield/kernelshield.env and configure netns:")
        print("  sudo python3 ~/kernel-shield/scripts/live_redteam_test.py")
        return 1

    token = load_token()
    ransom_proc = None
    mem_proc = None

    try:
        # 1. Health & Module Readiness Check
        log_info("1. Checking live systemd service health & all 5 modules...")
        code, ov = api_request("GET", "/api/v1/overview")
        if code != 200 or not ov.get("db_connected"):
            log_fail(f"Service overview check failed (HTTP {code}, db={ov.get('db_connected')})")
            return 1
        modules = {m["module_name"]: m["available"] for m in ov.get("modules", [])}
        log_pass(f"Live service active | DB connected | Modules: {modules}")

        # 2. API Security & Fuzz Testing
        log_info("2. Running API Authentication & Guardrail Fuzz Tests...")
        code, _ = api_request("POST", "/api/v1/mode", {"mode": "enforce"}, token=None)
        if code == 401:
            log_pass("Unauthenticated POST /api/v1/mode blocked (HTTP 401)")
        else:
            log_fail(f"Expected HTTP 401 without token, got {code}")

        code, _ = api_request("POST", "/api/v1/mode", {"mode": "enforce"}, token="invalid-token-000")
        if code == 401:
            log_pass("Invalid Bearer token rejected (HTTP 401)")
        else:
            log_fail(f"Expected HTTP 401 with bad token, got {code}")

        # Switch live daemon to ENFORCE mode
        code, resp = api_request("POST", "/api/v1/mode", {"mode": "enforce"}, token=token)
        if code == 200 and resp.get("mode") == "enforce":
            log_pass("Authenticated switch to ENFORCE mode succeeded (watch Dashboard top-right!)")
        else:
            log_fail(f"Failed to switch to ENFORCE mode: HTTP {code} {resp}")

        # Guardrail tests: block critical binary & system directory
        c1, _ = api_request("POST", "/api/v1/policies/block-exec", {"name": "bash"}, token=token)
        c2, _ = api_request("POST", "/api/v1/policies/protect-path", {"path": "/usr/bin"}, token=token)
        if c1 == 400 and c2 == 400:
            log_pass("Policy guardrails blocked tampering with 'bash' and '/usr/bin' (HTTP 400)")
        else:
            log_fail(f"Guardrail check failed: block-exec={c1}, protect-path={c2}")

        # 3. Module 1 + Correlation: Reverse Shell Kill-Chain (CORR-001)
        log_info("3. Simulating Reverse Shell Kill-Chain (CORR-001)...")
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.1)
        try:
            s.connect(("127.0.0.1", 4444))
        except Exception:
            pass
        finally:
            s.close()
        subprocess.run(["/bin/bash", "-c", "true"], check=False)
        time.sleep(1.0)
        log_pass("Triggered outbound C2 port 4444 + shell spawn sequence")

        # 4. Module 4: BPF LSM Synchronous Prevention (-EPERM)
        log_info("4. Testing BPF LSM Synchronous Kernel Enforcement (LSM-001)...")
        try:
            with open("/tmp/ks_protected/redteam_probe.txt", "w", encoding="utf-8") as f:
                f.write("should_be_blocked")
            log_fail("BPF LSM failed to block write to /tmp/ks_protected")
        except PermissionError:
            log_pass("BPF LSM blocked write to /tmp/ks_protected with -EPERM (PermissionError)")

        shutil.copy2("/bin/true", "/tmp/ks_blocked_bin")
        try:
            subprocess.run(["/tmp/ks_blocked_bin"], check=True)
            log_fail("BPF LSM failed to block execution of /tmp/ks_blocked_bin")
        except PermissionError:
            log_pass("BPF LSM blocked execution of /tmp/ks_blocked_bin with -EPERM (PermissionError)")

        # 5. Module 2: Ransomware Multi-Directory Spread + Kernel Quarantine + API Release
        log_info("5. Testing Ransomware Quarantine & Reversible API Release (CORR-003)...")
        for d in ("d1", "d2", "d3"):
            os.makedirs(f"/tmp/ks_rt_ransom/{d}", exist_ok=True)
        ransom_code = (
            "import os, time\n"
            "dirs = ['/tmp/ks_rt_ransom/d1', '/tmp/ks_rt_ransom/d2', '/tmp/ks_rt_ransom/d3']\n"
            "for i in range(22):\n"
            "    p = f'{dirs[i % 3]}/doc_{i}.txt'\n"
            "    with open(p, 'w') as f: f.write('enc')\n"
            "    os.rename(p, p + '.locked')\n"
            "    time.sleep(0.03)\n"
            "time.sleep(5)\n"
        )
        ransom_proc = subprocess.Popen(["python3", "-c", ransom_code])
        time.sleep(1.6)
        st = proc_state(ransom_proc.pid)
        if st == "T":
            log_pass(f"Ransomware simulator (PID={ransom_proc.pid}) quarantined & frozen (state=T)")
            # Test reversible release via REST API
            rel_code, _ = api_request("POST", "/api/v1/quarantine/release", {"pid": ransom_proc.pid}, token=token)
            time.sleep(0.3)
            if rel_code == 200 and proc_state(ransom_proc.pid) != "T":
                log_pass(f"Reversible release via API resumed PID={ransom_proc.pid} (SIGCONT)")
            else:
                log_fail(f"API release failed for PID={ransom_proc.pid} (HTTP {rel_code})")
        else:
            log_fail(f"Expected ransomware PID={ransom_proc.pid} state=T, got {st}")

        # 6. Module 3: XDP DDoS & Protocol Filter
        log_info("6. Testing XDP Packet Filter & Rate-Limiter on ks-xdp0...")
        if modules.get("xdp"):
            subprocess.run(["ip", "netns", "del", "ks_attacker"], stderr=subprocess.DEVNULL, check=False)
            subprocess.run(["ip", "netns", "add", "ks_attacker"], check=True)
            subprocess.run(["ip", "link", "set", "ks-xdp1", "netns", "ks_attacker"], check=True)
            subprocess.run(["ip", "netns", "exec", "ks_attacker", "ip", "addr", "add", "10.200.1.2/24", "dev", "ks-xdp1"], check=True)
            subprocess.run(["ip", "netns", "exec", "ks_attacker", "ip", "link", "set", "lo", "up"], check=True)
            subprocess.run(["ip", "netns", "exec", "ks_attacker", "ip", "link", "set", "ks-xdp1", "up"], check=True)

            # Flood 120 UDP packets (pps limit is 25 -> triggers XDP-002)
            flood_cmd = (
                "import socket\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                "for _ in range(120): s.sendto(b'ddos_sim', ('10.200.1.1', 9999))\n"
            )
            subprocess.run(["ip", "netns", "exec", "ks_attacker", "python3", "-c", flood_cmd], check=True)
            time.sleep(1.0)
            log_pass("XDP UDP flood (120 packets) sent across ks-xdp1 -> ks-xdp0")
        else:
            log_info("Skipping XDP traffic test (ks-xdp0 not attached)")

        # 7. Module 5: CrashGuard Memory Spike Containment (service limit = 400MB)
        log_info("7. Testing CrashGuard Proactive Memory Spike Containment (SYS-002)...")
        mem_code = (
            "import time\n"
            "buf = bytearray(450 * 1024 * 1024)\n"
            "for i in range(0, len(buf), 4096): buf[i] = 1\n"
            "time.sleep(10)\n"
        )
        mem_proc = subprocess.Popen(["python3", "-c", mem_code])
        time.sleep(2.3)
        mst = proc_state(mem_proc.pid)
        if mst == "T":
            log_pass(f"Runaway memory process (PID={mem_proc.pid}, 450MB) frozen by CrashGuard (state=T)")
        else:
            log_fail(f"Expected memory spike PID={mem_proc.pid} state=T, got {mst}")

        # 8. Verify Alerts Persisted in Live REST API
        time.sleep(1.5)
        log_info("8. Verifying generated alerts in REST API /api/v1/alerts...")
        _, al_resp = api_request("GET", "/api/v1/alerts", token=token)
        recent_rules = {a["rule_id"] for a in al_resp.get("alerts", [])[:25]}
        expected = {"CORR-001", "LSM-001", "CORR-003", "SYS-002"}
        if modules.get("xdp"):
            expected.add("XDP-002")

        for r in sorted(expected):
            if r in recent_rules:
                log_pass(f"Alert {r} confirmed in live REST API & PostgreSQL")
            else:
                log_fail(f"Alert {r} missing from recent alerts ({recent_rules})")

    finally:
        log_info("Cleaning up test artifacts and restoring OBSERVE mode...")
        if ransom_proc and ransom_proc.poll() is None:
            ransom_proc.kill()
        if mem_proc and mem_proc.poll() is None:
            mem_proc.kill()
        shutil.rmtree("/tmp/ks_rt_ransom", ignore_errors=True)
        for p in ("/tmp/ks_protected/redteam_probe.txt", "/tmp/ks_blocked_bin"):
            if os.path.exists(p):
                os.remove(p)

        # Return ks-xdp1 back to default namespace so ks-xdp0 stays ready for future tests
        subprocess.run(["ip", "netns", "exec", "ks_attacker", "ip", "link", "set", "ks-xdp1", "netns", "1"], stderr=subprocess.DEVNULL, check=False)
        subprocess.run(["ip", "link", "set", "ks-xdp1", "up"], stderr=subprocess.DEVNULL, check=False)
        subprocess.run(["ip", "netns", "del", "ks_attacker"], stderr=subprocess.DEVNULL, check=False)

        api_request("POST", "/api/v1/mode", {"mode": "observe"}, token=token)

    print("------------------------------------------------------------------")
    print(f"Live Red-Team Test Summary: \033[32m{PASSED} PASSED\033[0m, \033[31m{FAILED} FAILED\033[0m")
    print("------------------------------------------------------------------")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
