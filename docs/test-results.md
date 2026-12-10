# Test results

Every row says **where** it was run and **what evidence exists**. Nothing is listed as passed unless it
was executed. "Not tested" items are listed at the end on purpose.

**Environments**

| Name | Description |
|---|---|
| **RH** (real hardware) | Dual-boot laptop, **Kali Linux**, kernel `7.1.5+kali-amd64`, BTF present, BPF LSM active, cgroup v2, lockdown none, PostgreSQL 18.6, Firefox ESR 140, XFCE desktop. Run by the project owner; output pasted into the review chat. |
| **SB** (sandbox) | Ubuntu 24.04 userland in a container, Go 1.26.8, PostgreSQL 16. **No BPF/tracefs, no systemd, no root-only kernel features.** Run by the reviewer (Claude). |

> **The project's target platform is Ubuntu 24.04. No real-hardware test was run on Ubuntu 24.04.**
> All RH results are for Kali 7.1.5. Behaviour on the Ubuntu default kernel is unverified.

## A. Real hardware (RH) – Observe mode only

| ID | Test | Version | Result | Evidence / notes |
|---|---|---|---|---|
| RH-01 | `kernelshield-doctor` preflight | 1.1.x | **Pass** (12 OK, 1 WARN, 0 FAIL) | WARN = CrashGuard 400 MB limit is low for desktops. Kernel, BTF, BPF LSM, cgroup v2, PSI, lockdown, DB login, file perms, loopback bind all OK. |
| RH-02 | API without token returns 401 on `overview/alerts/events/audit` | 1.1.0 | **Pass** | Firefox network log: 401 + `WWW-Authenticate: Bearer`. Response headers seen: CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy`, `Cache-Control: no-store`. |
| RH-03 | Dashboard shows data after entering the token | 1.1.x | **Pass** (owner report: "data varudhu") | No screenshot kept. **Browser-console CSP errors were not reported/confirmed** (see D-3). |
| RH-04 | Process, filesystem and network events flow; persisted to PostgreSQL | 1.1.x | **Pass** | `[STATS] ... db(events=… alerts=… audit=… err=0)` growing over time. |
| RH-05 | Audit trail stays writable with the **append-only** DB role (INSERT only on `audit_logs`) | 1.1.x | **Pass** | `audit=` counter increased with `err=0` under the real agent. |
| RH-06 | Desktop apps no longer look like ransomware (FS-003/FS-004) | 1.1.4 | **Pass (limited window)** | Journal grep for `[high]/[critical]` from the 1.1.4 install until the next day contained only the intentional simulation and one SYS-002 (RH-09). Before 1.1.4 the same journal had hundreds of FS-003/004 *high* alerts for Firefox, Thunar, git, systemd, udev, cp, rm. Machine uptime in the window was not recorded; not a long soak test. |
| RH-07 | `go test` binaries in `/tmp` are **not** critical (PROC-002/CORR-002 → low) | 1.1.3–1.1.8 | **Pass** (repeated) | Automatic check inside the updater: `CORR-002 critical = 0` (18–54 low alerts per run), repeated on every update. |
| RH-08 | Harmless ransomware simulation (30 files renamed `*.locked` by one python3 process) | 1.1.3–1.1.8 | **Pass** (repeated) | FS-002 critical, FS-003 medium, CORR-003 critical (score 98). Alert text shows `[exe=python3.14]`. |
| RH-09 | Resource guard false positive (`dpkg-deb` 100 % CPU, SYS-002 high) | 1.1.4 | **Found, fixed in 1.1.5** | CPU now needs 30 s sustained; build/compression tools allow-listed (only from system dirs). Not seen again since; **not stress-tested**. |
| RH-10 | Reverse-shell port detection: `nc 127.0.0.1 4444` | 1.1.0, re-run on 1.1.8 (2026-12-10) | **Pass** (both runs) | NET-001 high + NET-002 high (`nc`, UID 1000, 127.0.0.1:4444). The second run is after the NET-003 rework. |
| RH-11 | NET-003 no longer alerts on normal browsing | 1.1.4 | **Partial** | After 1.1.4 only a *low* NET-003 for 60 DNS connections at login was seen; no medium for HTTPS bursts. Short observation. |
| RH-12 | Service starts after reboot | 1.1.4 | **Pass** | `systemctl is-active` = `active`; clean boot journal; DB persisted. |
| RH-13 | Crash loop after reboot (`mkdir /tmp/ks_protected: read-only file system`; unset `KS_XDP_IFACE`) | 1.1.0–1.1.2 | **Found, fixed in 1.1.3** | Cause: `ProtectSystem=strict` made `/tmp` read-only. Fix: `ReadWritePaths`, built-in `Environment=` defaults, demo sandbox non-fatal. Confirmed by RH-12. |
| RH-14 | PostgreSQL cluster not started at boot → agent ran memory-only ~23 h | 1.1.5 | **Found, fixed in 1.1.6/1.1.7** | `postgresql.service` finished but `postgresql@18-main` was not started (unit `enabled-runtime`). Root cause of that boot not fully explained. |
| RH-15 | **Database failure test** (`scripts/db_failure_test.sh`) | 1.1.8 | **Pass 6/6** (2026-12-09) | A) agent starts with DB down → `db=disabled`; DB returns → `PostgreSQL is available again` → restart → `db(events=9778 … err=0)` within ~22 s. B) `kernelshield-db.service` found cluster `18/main` down and started it in ~3 s. |
| RH-17 | **Reboot** with the 1.1.7+ boot units (`kernelshield-db.service`) | 1.1.8 (2026-12-10) | **Pass** | `systemctl is-active kernelshield` = `active`; `pg_lsclusters`: `18/main online`; first `[STATS]` 3 s after the agent started: `db(events=7872 alerts=519 audit=1706 err=0)` (no `db=disabled`). **Limit:** in this boot the cluster came up, but it is not known whether systemd or `kernelshield-ensure-db` started it; the earlier failure (cluster not started at boot) did not recur, so that case is still proven only by RH-15 B (restart of the unit). |
| RH-18 | **Released package 1.1.9**: upgrade from 1.1.8, preflight, database failure test | 1.1.9 (2026-12-10) | **Pass** | `dpkg -i` upgrade clean. `kernelshield-doctor`: 13 OK, 1 WARN (CrashGuard 400 MB limit), 0 FAIL. `scripts/db_failure_test.sh`: **6/6 PASS** (agent self-restart in ~22 s: `18:26:59 available again` → `18:27:05 Started` → `18:27:21 db(events=5265 … err=0)`; `kernelshield-ensure-db` started the stopped cluster in ~3 s). |
| RH-16 | Install / upgrade / re-provision on PostgreSQL 18 | 1.1.0–1.1.8 | **Pass** | `kernelshield-setup` idempotent, random DB password, migrations 001+002. |

**Binary identity (1.1.8 vs 1.1.9).** The real-hardware tests up to RH-17 ran on 1.1.8; RH-18 ran on the released 1.1.9. The two agent binaries have different SHA-256 because Go embeds the git commit in the binary: `go version -m` on both differs **only** in the `mod` pseudo-version, `vcs.revision` and `vcs.time` (same Go 1.26.7, same dependencies, same build flags), and `git diff d23e6a3..v1.1.9` is empty for `cmd/`, `internal/`, `bpf/` and the package scripts/units. Builds from `main` after the `-buildvcs=false` change are byte-reproducible (verified in the sandbox: identical hash across commits and checkout directories).

## B. Sandbox (SB) – automated

| ID | Test | Result |
|---|---|---|
| SB-01 | `go vet ./...` and `go test -race ./...` on every package (including all tests added by the audit) | **Pass** at every commit |
| SB-02 | API: all read routes need the token (401/200), empty token fails closed (503), Host/Origin guards, CSP and security headers, failed-login audit rate limit, public `/health` is minimal | **Pass** (httptest against the real handler chain) |
| SB-03 | CrashGuard: sustained window, CPU vs memory windows, allow-list needs a trusted executable path, **real `pidfd` SIGSTOP/SIGCONT of a child process**, refusal on PID-identity mismatch | **Pass** |
| SB-04 | Detectors: distinct-file counting, noise paths, corroboration (renames/deletes), build-tool and bulk-tool downgrade, NET-003 scan vs browser, PROC-003 parents | **Pass** (unit tests; the same patterns were later confirmed on RH) |
| SB-05 | Policy: absolute-path validation, tampered demo-sandbox directory refused | **Pass** |
| SB-06 | `.deb` install / upgrade 1.0.0→1.1.x / remove / purge; env-file repair of missing/empty keys; random DB password; legacy password rotated | **Pass** |
| SB-07 | PostgreSQL 16: migrations, **audit_logs append-only** (UPDATE/DELETE denied), app role cannot create tables, retention prune | **Pass** |
| SB-08 | `kernelshield-ensure-db` on a really stopped cluster, and the failure path (error text printed, boot not failed) | **Pass** |
| SB-09 | Static PIE binary (`ELF DYN`, `GNU_RELRO`) | **Pass** |
| SB-10 | `shellcheck -S warning` on all package and helper scripts | **Pass** |

## C. Not tested (do not assume these work)

| ID | Item | Why |
|---|---|---|
| NT-1 | **Enforce mode** of any kind | Never enabled; only Observe was run. |
| NT-2 | **BPF LSM enforcement** (`-EPERM` on protected paths / blocked binaries) | The LSM program loads and the agent starts on RH, but no block was exercised. |
| NT-3 | **XDP filtering / rate limiting** | Disabled by default (`KS_XDP_IFACE=ks-xdp-off`); never attached on RH or in SB. Default 25 pps per source would drop normal traffic on a real NIC. |
| NT-4 | **CrashGuard freeze on real desktop processes** | Only a unit test with a child `sleep` (SB-03). |
| NT-5 | PSI alerts (SYS-001) | Not triggered. |
| NT-6 | `scripts/live_redteam_test.py` and `scripts/verify_all.sh` | Not run. `verify_all.sh` previously hard-coded the removed DB password; it now reads `KS_DB_DSN` but remains untested. |
| NT-7 | Ubuntu 24.04 default kernel, Secure Boot **on**, other distributions | Only Kali 7.1.5 (Secure Boot state not recorded). |
| NT-8 | Browser console / CSP violations on the dashboard (D-3) | Needs a browser check by the owner. |
| NT-11 | A **boot in which the PostgreSQL cluster is not started by systemd** (the original failure) | RH-17 rebooted fine on 1.1.8, but the cluster started normally that time. `kernelshield-db` was exercised by restarting the unit (RH-15 B) with the wrapper masked, not by a real failing boot. |
| NT-9 | Eight-hour or longer soak, memory growth, ring-buffer loss counters under load | Not measured. |
| NT-10 | Review of `bpf/*.c` (verifier-safety, races, map limits) | Not reviewed. |

## D. Open verification items

* D-1 Explain why `postgresql@18-main` was not started at the boot of 2026-12-07 10:31.
* ~~D-2 Re-run the reverse-shell test~~ closed 2026-12-10 (RH-10 re-run on 1.1.8).
* D-3 Open the dashboard with the token and confirm there are no CSP errors in the browser console.

## Reproduce

```bash
sudo kernelshield-doctor                  # RH-01
go vet ./... && go test -race -count=1 ./...   # SB-01…05
bash scripts/db_failure_test.sh           # RH-15 (needs >= 1.1.8, PostgreSQL on port 5432)
```
