# Security and reliability audit summary

Scope: Go agent, REST API, embedded web UI, `.deb` packaging, PostgreSQL provisioning, systemd units, helper scripts.
**Not in scope / not done:** review of `bpf/*.c`, enforcement paths on real hardware, penetration test.

Evidence for each fix is in `test-results.md`. Versions are the package version that contains the fix.

## Found by code review

| Finding | Severity | Fixed in |
|---|---|---|
| All read endpoints (events, alerts, audit, policies) were reachable without a token | High | 1.1.0 |
| Empty token disabled authentication (fail-open) | High | 1.1.0 |
| Hard-coded database password `ks_local_dev_pass` (packaging **and** binary default) | High | 1.1.0 (random per-install password; legacy one rotated) |
| Audit table writable/deletable by the application DB role | High | 1.1.0 (append-only for the app role) |
| CrashGuard allow-list matched only the process *name* (any process could rename itself and become immune) and was Kali-specific | High | 1.1.0 |
| Demo XDP interface attached by default (false sense of protection) and 25 pps default | High | 1.1.0 (XDP off by default) |
| `protect-path` created directories as root for any API-supplied path | Medium | 1.1.0 |
| SIGSTOP/SIGCONT by numeric PID (PID reuse) | Medium | 1.1.0 (`pidfd` + start-time check) |
| No Host/Origin validation, no CSP, inline script, token in `localStorage` | Medium | 1.1.0 (guards, CSP, `/app.js`, `sessionStorage`) |
| Failed logins flooded the audit table | Medium | 1.1.0 (rate limited) |
| Generated token written to the journal | Medium | 1.1.0 |
| Audit write errors silently ignored | Medium | 1.1.0 |
| Packaging: silent `postinst`, template1 changes, wrong permissions, no migrations/doctor | Medium | 1.1.0 |
| Non-PIE binary | Low | 1.1.0 |
| Notification text built from attacker-controlled names | Low | 1.1.0 |
| Pre-created `/tmp/ks_protected` symlink could redirect protection | Low | 1.1.3 |

## Found by running on real hardware

| Finding | Fixed in |
|---|---|
| Hundreds of false *high* "ransomware" alerts from Firefox, Thunar, git, systemd, udev (counted raw operations, not distinct user files) | 1.1.1 |
| `go test`/compiler binaries in `/tmp` raised **critical** CORR-002 | 1.1.2 |
| **Crash loop after reboot**: hardening made `/tmp` read-only and the agent aborted; empty env keys swallowed flags | 1.1.3 |
| NET-003 alerted on ordinary browser HTTPS bursts | 1.1.4 |
| SYS-002 flagged `dpkg-deb`/compilers at 100 % CPU (would be frozen in Enforce) | 1.1.5 |
| PostgreSQL cluster not started at boot → agent ran memory-only for hours and never retried | 1.1.6 (self-restart when DB returns), 1.1.7 (start the cluster at boot), 1.1.8 (real error text) |

## Open

See `limitations.md`. Highest value next: process-tree aggregation for ransomware, review of `bpf/*.c`, CI-built eBPF objects, HttpOnly session login + TLS, cgroup throttling instead of SIGSTOP, an Enforce-mode test plan in a disposable VM.
