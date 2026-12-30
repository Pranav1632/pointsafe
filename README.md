# PointSafe

**Security and live state-inspection toolkit for [Virtax](https://virtax.dev) VM snapshots (Points).**

PointSafe boots Virtax Points inside strictly air-gapped (`egress: false`) ephemeral clones, collects **both disk and live runtime state** (`/proc/*/environ`, `/proc/*/cmdline`, listening sockets, running processes, packages, configs, SUID/cron), diffs changes against an approved baseline (**PointDiff**), and scans for exposed secrets and sensitive artifacts (**PointScan**) — emitting redacted, CI-ready reports before a golden template is pinned or shared.

> **Scope note:** PointSafe performs a **Point inspection and secret-exposure assessment**. A passing scan does **not** guarantee that a VM is completely secure.

## What Was Built (Virtax Holiday Hackathon: 21 Dec 2026 – 2 Jan 2027)

Everything in this repository is new TypeScript code built during the hackathon using the official `virtax` (`^0.1.27`) SDK:

- **Air-gapped inspection runner (`src/virtax/`)** — creates/reuses an isolated `egress: false` network, follows `waitForReady` → `disk.copy` → `machine.create(from: point)` without mutating source Points, and guarantees `stop` + `remove({ disks: "all" })` inside `finally`.
- **Unified POSIX collector (`src/collector/`)** — works on BusyBox/Alpine and Debian/Ubuntu OCI microVMs without installing Node or Python inside the guest; collects OS, files/hashes, packages (`dpkg`/`apk`/`rpm`), running processes, listening TCP/UDP sockets, SUID/SGID binaries, cron files, SSH `authorized_keys` count, env keys, and in-memory secret candidates.
- **PointScan (`src/scan/`)** — detects secrets across **disk files AND live `/proc/*/environ` + `/proc/*/cmdline`** (runtime state missed by static image scanners like Trivy/Gitleaks), with centralized SHA-256 fingerprinting and preview redaction so raw secret values never enter reports.
- **PointDiff (`src/diff/`)** — diffs files (with redacted unified text diffs on configs), packages, processes (with redacted cmdlines), listening ports, SUID/SGID, cron, SSH keys, and env keys, flagging risky drift.
- **Unified reports (`src/report/`)** — `text`, `json`, `markdown`, self-contained single-file `html`, and `sarif` (2.1.0), plus CI gating (`--fail-on`, `--fail-on-new-port`, `--fail-on-new-suid`).
- **Tests & Live KVM CI (`.github/workflows/`, `tests/`, `fixtures/`)** — wire-level `virtax/testing` integration tests (including canary-leak checks across all 5 formats and error-path cleanup verification) plus a live single-node Virtax KVM workflow on GitHub Actions `ubuntu-26.04`.

## Architecture

```text
Virtax Point(s)
   └─► Ephemeral Clone(s) on dedicated network (egress: false)
          └─► Unified POSIX Collector (disk + /proc live state)
                 ├─► PointDiff (files, pkgs, procs, ports, SUID, env keys)
                 └─► PointScan (disk + /proc environ/cmdline secrets, artifacts)
                        └─► Redaction Engine (masked previews + SHA-256 only)
                               └─► Report (text | json | markdown | html | sarif)
   └─► finally: stop + remove({ disks: "all" }) — source Points untouched
```

## Quick Start

```bash
npm install
npm run check
npm run build
npm test
npm run demo:mock   # runs against virtax/testing and writes reports/mock-report.*
```

### Against a Live Virtax Cluster

```bash
export VIRTAX_API=https://api.example.com
export VIRTAX_API_KEY=...

# Compare two Points (PointDiff)
node --import tsx src/cli.ts diff <baseline-point> <target-point>

# Scan a single Point for exposed secrets (PointScan)
node --import tsx src/cli.ts scan <point-id> --fail-on high

# Combined assessment with self-contained HTML or SARIF output
node --import tsx src/cli.ts inspect <target-point> --baseline <baseline-point> \
  --format html --out reports/pointsafe.html --fail-on high --fail-on-new-port
```

## License

Apache-2.0
