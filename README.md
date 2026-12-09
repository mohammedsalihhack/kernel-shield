# KernelShield

**KernelShield** is a Linux kernel security observability, correlation and (optional) enforcement agent built with **Go**, **eBPF (CO-RE)**, **PostgreSQL** and an embedded **React** dashboard.

> **Status: hardened prototype.** Observe mode is tested on one real machine (Kali, kernel 7.1.5). **Enforce mode, BPF-LSM blocking and XDP filtering have not been tested.** Read [`docs/limitations.md`](docs/limitations.md) and [`docs/test-results.md`](docs/test-results.md) before relying on it.

## Modules and their maturity

| Module | What it does | Maturity |
|---|---|---|
| Process & network monitor (`execmon`, `netmon`) | Process executions and outbound connections via eBPF tracepoints; correlates reverse-shell (`CORR-001`) and dropper (`CORR-002`) chains | **Tested on real hardware** (Observe) |
| Filesystem monitor (`fsmon`) | Detects ransomware-like behaviour in user-data locations: file bursts, encryption-extension renames, `CORR-003` | **Detection tested on real hardware** (simulation + desktop soak). Automatic blocking/freezing in Enforce mode: **untested** |
| BPF LSM guard (`lsmguard`) | Synchronous `-EPERM` for protected paths / blocked binaries | Program **loads** on real hardware; **blocking untested** |
| XDP filter (`xdpfilter`) | IP deny list, protocol filter, per-source rate limit | **Disabled by default, untested** |
| Resource guard (`guard`) | PSI and per-process CPU/memory alerts (`SYS-001/002`); optional `SIGSTOP` in Enforce | Alerts observed; **freeze unit-tested only** |

## Key features

* **Policy modes:** `observe` (default), `alert`, `enforce`. Nothing is blocked in Observe.
* **API security:** every route except `/api/v1/health` needs `Authorization: Bearer <token>` (constant-time compare, fail-closed), Host/Origin checks, CSP and security headers. Single shared token, no TLS, loopback only.
* **Persistence & audit:** PostgreSQL with an **append-only** audit table for the application role. If the database is down the agent runs memory-only, then restarts itself when it returns; `kernelshield-db.service` starts a stopped local cluster before the agent (tested by restarting the unit; a real boot where the cluster fails to start has not been re-tested).
* **Operations:** `kernelshield-doctor` (preflight with fixes), `kernelshield-token`, `kernelshield-setup`, daily retention timer, systemd unit with a built-in default for every setting.
* **Single binary:** eBPF objects, SQL migrations and the UI are embedded (`http://127.0.0.1:8080`).

## Install (`.deb`)

Requirements: Linux ≥ 5.8 with BTF; BPF LSM needs `lsm=…,bpf` on the kernel command line (the doctor prints the exact line). Tested on Kali 7.1.5 (**not** yet on Ubuntu 24.04).

```bash
./scripts/build_deb.sh                       # runs vet + race tests, builds a static PIE binary
sudo apt install -y ./dist/kernelshield_1.1.8_amd64.deb
sudo kernelshield-doctor                     # read the FAIL/WARN lines first
sudo kernelshield-token                      # API token for the dashboard
```
Open `http://127.0.0.1:8080/`, paste the token in the top bar. Keep **Observe** mode for several days before considering Enforce.

## Verify

```bash
go vet ./... && go test -race -count=1 ./...     # unit tests (no root needed)
sudo kernelshield-doctor                          # kernel/DB/service posture
bash scripts/db_failure_test.sh                   # database-failure test (needs PostgreSQL on 5432)
```
`scripts/verify_all.sh` and `scripts/live_redteam_test.py` are **not verified** against the current version; run them only in a disposable VM.

## Documentation

* [`docs/test-results.md`](docs/test-results.md) – what was tested, where, with what result (and what was **not**)
* [`docs/limitations.md`](docs/limitations.md) – known weaknesses
* [`docs/security-audit.md`](docs/security-audit.md) – audit findings and fixes

## License

Apache License 2.0, see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). The eBPF C programs in `bpf/` declare the kernel license string `Dual BSD/GPL`, which the Linux kernel requires for GPL-only helpers. Third-party components: [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).

## Safety

Use a disposable VM with snapshots for anything disruptive. Never aim attack traffic at systems you do not own.
