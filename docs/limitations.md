# Limitations (read before relying on KernelShield)

KernelShield is a **hardened prototype**, not a finished security product. These limits are known.

## What it cannot do
* **A host agent can be defeated by an attacker with full root or kernel control** (unload the agent, tamper with the kernel, hide from `/proc`).
* **It does not recover encrypted files.** Ransomware detection is behavioural and happens after the first files are touched.
* **XDP does not stop volumetric DDoS** that saturates your uplink, nor application-layer attacks.
* **It does not guarantee crash prevention.** CrashGuard reacts to resource pressure; it cannot predict hardware faults or kernel bugs.

## Detection weaknesses
* Ransomware counters are **per PID**. A script that starts a new process for every file (`for f in *; do openssl enc …; done`) is not aggregated by FS-003/FS-004. Process-tree / per-user aggregation is not implemented.
* FS-002 relies on a list of "encryption" extensions (`.locked`, `.enc`, …). Other extensions are not caught by that rule.
* Allow-lists and severity downgrades by **process name** (`go`, `cp`, `xfce4-*`, …) can be spoofed by renaming a process. They only lower the severity to *low*; they never hide the event. CrashGuard's exemptions additionally require the executable to live in a system directory.
* FS-003/FS-004 only watch user-data locations (`/home` outside hidden directories, `/root`, `/srv`, `/mnt`, `/media`, `/tmp/ks_*`). Activity elsewhere is intentionally ignored.
* Rule quality was tuned on **one desktop (Kali/XFCE)**. Other workloads will produce different false positives; run Observe for days first.

## Enforcement
* **Enforce mode was never exercised.** BPF LSM blocking (`-EPERM`), SIGSTOP freezing and XDP dropping are implemented but untested on real hardware (see `test-results.md` NT-1…NT-5).
* CrashGuard freezes with `SIGSTOP`; a frozen process holding locks can hang other programs. A cgroup throttle (`cpu.max`, `memory.high`) would be safer and is not implemented.
* XDP is **off by default**. The built-in default of 25 packets/s per source IP would drop normal traffic on a real NIC.

## Management plane
* One **shared API token**; no users, roles or per-person audit identity (audit actor is a fixed label).
* The token is kept in the browser's `sessionStorage` (cleared with the tab) and sent as a Bearer header. No HttpOnly cookie session, no TLS. The API listens on `127.0.0.1` only; do not expose it without a TLS reverse proxy (`KS_ALLOWED_HOSTS`).
* All API routes except `/api/v1/health` require the token; the dashboard needs it typed in.

## Data and reliability
* If PostgreSQL is down, events/alerts/audit exist **only in memory and the journal** and are lost on restart; there is no replay buffer. The agent re-enables persistence when the database returns (restart within ~30 s) but the outage window is not back-filled.
* `kernelshield-ensure-db` and the doctor assume a Debian-style local cluster on port 5432 (`pg_lsclusters`). Remote or non-Debian PostgreSQL is not handled.
* `audit_logs` is never pruned automatically (append-only by design) and will grow.
* GIN index on event attributes: write cost on small machines (4 GB VM) was not benchmarked.
* Ring-buffer loss counters and memory growth under load were not measured.

## Supply chain and platform
* Prebuilt eBPF objects (`*.o`) are committed. They cannot be verified against `bpf/*.c` by reviewers; build them in CI and publish hashes.
* **The C/eBPF sources (`bpf/*.c`) were not security-reviewed.**
* Requires Go ≥ the version in `go.mod` to build, Linux ≥ 5.8 with BTF; BPF LSM needs `lsm=…,bpf` on the kernel command line.
* Real-hardware testing was done on **Kali 7.1.5, not on Ubuntu 24.04** (the declared target).
* Startup creates a demo directory `/tmp/ks_protected` and a demo blocked-binary rule for the red-team scripts. They are lab conveniences; a tampered `/tmp/ks_protected` is refused.
