# KernelShield

**KernelShield** is a unified Linux kernel security observability, correlation, and enforcement agent built with **Go**, **eBPF (CO-RE)**, **PostgreSQL**, and an **embedded React 18 SOC Dashboard**.

## Core Security Modules

1. **Process & Network Monitor (`execmon`, `netmon`)** — Tracks process executions and outbound network connections via eBPF tracepoints and correlates reverse-shell kill chains (`CORR-001`) and dropper chains (`CORR-002`).
2. **Filesystem & Ransomware Quarantine (`fsmon`)** — Detects rapid multi-directory file modification bursts and encryption-extension renames (`CORR-003`), automatically blocking writes in-kernel and freezing offending PIDs (`SIGSTOP`).
3. **XDP DDoS & Protocol Filter (`xdpfilter`)** — Drops denylisted IPs, disallowed protocols (`XDP-003`), and packet floods (`XDP-002`) at the NIC driver layer.
4. **BPF LSM Synchronous Enforcement (`lsmguard`)** — Synchronously blocks unauthorized writes to protected directories and execution of blocked binaries with `-EPERM` (`LSM-001`), backed by safety guardrails for critical system paths and binaries.
5. **PSI CrashGuard (`guard`)** — Monitors kernel Pressure Stall Information (`/proc/pressure`) and per-process resource spikes (`SYS-001`, `SYS-002`) to proactively freeze runaway processes before system lockup.

## Key Features

- **Single Embedded Binary:** eBPF bytecode, SQL migrations, and React 18 SOC UI bundled into one Go binary (`http://127.0.0.1:8080`).
- **Live Policy Modes:** Switch dynamically between `OBSERVE`, `ALERT`, and `ENFORCE` without restarting the daemon.
- **API Security:** Constant-time Bearer token authentication (`KS_API_TOKEN`) protecting all state-changing `POST` endpoints.
- **Persistence & Audit Trail:** PostgreSQL storage for events, alerts, policies, module health, and admin audit logs (with graceful in-memory fallback).
- **Desktop Integration:** `systemd` background service, `libnotify` desktop popup alerts for critical threats, and a Linux Applications Menu launcher.

## Quick Installation (`.deb` Package)

Build or download the standalone Debian package (`kernelshield_1.0.0_amd64.deb`) on Linux 5.8+ (BTF & BPF LSM enabled):

```bash
./scripts/build_deb.sh
sudo apt install -y ./dist/kernelshield_1.0.0_amd64.deb
```

Retrieve your generated API Bearer token:

```bash
sudo grep KS_API_TOKEN /etc/kernelshield/kernelshield.env
```

Open the SOC Console at `http://127.0.0.1:8080/`.

## Verification & Testing

Run Go unit tests across all packages:

```bash
go test ./...
```

Run the 17-point live red-team verification suite against the active `systemd` service:

```bash
sudo python3 scripts/live_redteam_test.py
```
