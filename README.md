# PointSafe

[![CI](https://github.com/Pranav1632/pointsafe/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Pranav1632/pointsafe/actions/workflows/ci.yml)
[![Virtax Live KVM Proof](https://github.com/Pranav1632/pointsafe/actions/workflows/virtax-live.yml/badge.svg?branch=main)](https://github.com/Pranav1632/pointsafe/actions/workflows/virtax-live.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Air-gapped security & live runtime state-inspection tool for [Virtax](https://virtax.dev) VM snapshots (Points).**

[Live Viewer](https://weak-frost.boxd.sh) &middot; [Live KVM Proof (`53154405826`)](https://github.com/Pranav1632/pointsafe/actions/runs/53154405826) &middot; [Architecture](ARCHITECTURE.md) &middot; [Trust Model](#trust-model-and-limitations)

PointSafe works on **stock Virtax** (no fork required). It boots Virtax OCI Points inside isolated, ephemeral clones — each clone on its own private Virtax network with control-plane-verified `egress: false` — collects **disk + live runtime state** (`/proc/*/environ`, `/proc/*/cmdline`, optional bounded `/proc/*/mem`, sockets, processes, packages, configs, SUID/cron), diffs against an approved baseline (**PointDiff**), and scans for exposed secrets and sensitive artifacts (**PointScan**).

> **Scope:** PointSafe performs a **Point inspection and secret-exposure assessment**. A passing scan does **not** guarantee a VM is completely secure.

---

## Screenshots

### Interactive zero-CDN report (`live-report.html` from real Virtax KVM)

![PointSafe interactive live KVM report showing 9 findings, redacted previews, live RAM/env hits, and risky state drift](docs/screenshots/live-report.png)

### Hosted report hub (`serve-reports.mjs` on `weak-frost.boxd.sh`)

![PointSafe hosted report hub showing live telemetry bar, KPI strip, severity breakdown bars, and triage links](docs/screenshots/viewer-hub.png)

*(Captured locally from the exact `serve-reports.mjs` HTML and `live-report.html` artifacts; the live Boxd proxy at [`https://weak-frost.boxd.sh`](https://weak-frost.boxd.sh) has default bot protection enabled — open it in a browser.)*

---

## Why PointSafe?

| Capability | Static disk scanner | PointSafe on Virtax |
| --- | :---: | :---: |
| Disk secrets, `.env`, SSH keys (incl. renamed `id_rsa_v2`) | Yes | **Yes** |
| Secrets frozen in live `/proc/*/environ` & `/proc/*/cmdline` | No | **Yes** |
| Heap / anonymous RAM-only secrets (`--include-proc-mem`) | No | **Yes** |
| State drift (ports, SUID, cron, packages, processes, mode changes) | No | **Yes** (`PointDiff`) |
| Isolated per-clone Virtax networks (`egress === false` readback) | N/A | **Yes** |
| Zero raw leaks across `text` / `json` / `md` / `html` / `sarif` | Varies | **Yes** (`0` canary leaks) |
| Works on stock Virtax (no cluster fork) | N/A | **Yes** |

---

## Live KVM proof

[`Virtax Live KVM Proof`](https://github.com/Pranav1632/pointsafe/actions/workflows/virtax-live.yml) installs a real single-node Virtax cluster on a GitHub Actions `ubuntu-26.04` KVM runner, captures clean and mutated Alpine 3.21 Points, runs PointSafe with `--include-proc-mem`, checks every report format for raw canary secrets, and verifies zero leftover VMs/disks.

Latest green receipt — run [`53154405826`](https://github.com/Pranav1632/pointsafe/actions/runs/53154405826) (`06d4bfd`, CI [`53154405819`](https://github.com/Pranav1632/pointsafe/actions/runs/53154405819) green):

| Metric | Measured result |
| --- | --- |
| Total inspection wall | **`3359 ms`** (`167 ms` baseline boot / `175 ms` target boot) |
| Air gap & isolation | Separate per-clone networks, control-plane `egress: false`, `dnsBlocked=true` |
| PointScan findings | **`9`** (`3` critical, `4` high, `2` medium, `0` low) |
| Live env + RAM secrets | `RUNTIME_API_KEY` in `proc/*/environ`; heap-only `RAM_ONLY_API_KEY` in `proc:pid=12(awk)/mem:anon` (`proc-mem`) |
| PointDiff drift | **`16`** changes (+4 files, ~1 file, +3 procs, new `tcp6 :::9099`, SUID binary, cron file, +5 env keys) |
| Raw canary leaks | **`0`** across all artifacts (`text`, `json`, `markdown`, `html`, `sarif`) |
| Leftover resources | `machines 0 -> 0`, `disks 2 -> 2` (`No machines.`, `No disks.`) |
| Automated tests | **`57 / 57`** passing across `11` suites (Windows + Linux + `weak-frost` 15-min selftest) |

---

## Architecture

```mermaid
flowchart LR
  CLI["CLI / MCP Agent"] --> RUN["Virtax Lifecycle (per-clone nets, egress: false)"]
  RUN --> CLONES["Ephemeral Clones (Baseline & Target)"]
  CLONES --> COL["POSIX Collector (disk + /proc + optional mem)"]
  COL --> DIFF["PointDiff"]
  COL --> SCAN["PointScan (deterministic rules + scorer)"]
  SCAN --> REDACT["Redaction Engine (masks + SHA-256)"]
  DIFF --> REDACT
  REDACT --> REPORTS["Reports (text / json / md / html / sarif)"]
  REPORTS --> EXPLAIN["Optional Explain Triage"]
  REPORTS --> VIEWER["Hosted Boxd Viewer"]
```

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for all **8 detailed Mermaid diagrams**: component overview, end-to-end sequence, in-guest collector pipeline, secret detection & redaction, PointDiff, cleanup & recovery state machine, optional `explain`/MCP flow, and CI/hosted-viewer flow.

---

## Quick start

```bash
npm install
npm run check
npm run build
npm test
npm run demo:mock   # wire-level virtax/testing fake -> reports/mock-report.*
```

### Against a live Virtax cluster

```bash
export VIRTAX_API=https://api.example.com
export VIRTAX_API_KEY=...

# Scan a Point (including bounded live /proc/*/mem)
node dist/cli.js scan <point-id> --include-proc-mem --fail-on high

# Diff two Points (each clone runs on its own isolated private network)
node dist/cli.js diff <baseline-point> <target-point> --fail-on-new-port --fail-on-new-suid

# Combined inspect with self-contained HTML or SARIF report
node dist/cli.js inspect <target-point> --baseline <baseline-point> \
  --include-proc-mem --format html --out reports/pointsafe.html --fail-on high
```

---

## CLI reference

```text
pointsafe diff <baseline-point> <target-point> [options]
pointsafe scan <point-id> [options]
pointsafe inspect <target-point> [--baseline <baseline-point>] [options]
pointsafe explain <report.json> [--format text|markdown|json] [--llm] [options]
pointsafe mcp [--root <dir>] [--disable-llm]
```

Key flags: `--format text|json|markdown|html|sarif`, `--out <path>`, `--fail-on low|medium|high|critical`, `--fail-on-new-port`, `--fail-on-new-suid`, `--include-proc-mem`, `--network <prefix>`, `--keep`, `--llm` (optional, redacted input only), `--root <dir>` / `--disable-llm` (for `mcp`).

**Exit codes:** `0` pass, `1` policy failure or error, `2` missing command, `130` interrupted (after cleanup).

---

## Deterministic detection & optional AI/agents

**Core scanning, redaction, diffing, and CI gating are 100% deterministic** — zero API key, zero internet, zero token cost.

- **Known-prefix rules:** PEM private keys (RSA/EC/DSA/OPENSSH/PGP/encrypted), AWS IDs, GitHub, OpenAI, Anthropic, Google, Slack, Stripe, Boxd/Virtax, DB URIs, JWTs.
- **Expanded sensitive assignments:** single shared keyword list across detection & redaction (`secret`, `token`, `password`, `passwd`, `passphrase`, `credential`, `creds`, `pwd`, `api_key`, `access_key`, `private_key`, `auth_token`, `refresh_token`, `session_key`, `signing_key`, `encryption_key`, `master_key`, `client_secret`, `webhook_secret`, `hmac_key`, `jwt_secret`, `db_pass`, `connection_string`, etc.), including dotted keys (`db.password`) and quoted phrases.
- **Prefix-independent unknown-key scorer (`unknown-key-token`):** deterministic multi-signal heuristic (length, mixed character classes / `prefix_payload` shape, Shannon entropy, unique-char ratio, structural deny-list for UUIDs, pure hex hashes, URLs, paths, semver, timestamps, and public keys) in high-signal contexts (`.env*`, `credentials`, `secrets`, `/proc/*`, and config assignments).
- **Renamed SSH key artifacts:** matches `id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa` and renamed variants (`id_rsa_v2`, `id_ed25519_prod`), excluding `.pub`.
- **Optional `pointsafe explain`:** deterministic offline `P0`–`P3` remediation triage by default; `--llm` opts in to sending *only* masked previews and SHA-256 fingerprints to OpenAI/Anthropic.
- **Optional `pointsafe mcp`:** zero-dependency JSON-RPC 2.0 stdio MCP server (`pointsafe_explain_report`, `pointsafe_list_findings`, `pointsafe_scan_point`, `pointsafe_diff_points`, `pointsafe_inspect_point`). Use `--root <dir>` and `--disable-llm` to enforce symlink-checked path containment and zero outbound LLM calls. Verified live with Codex on `weak-frost`.

---

## Trust model and limitations

Read these honestly before relying on a passing scan:

- **In-guest collector trust (biggest limitation):** The collector runs *inside* the cloned VM using that guest's `sh`, `find`, `awk`, and `/proc`. A compromised or backdoored image could intercept those commands, hide files, or forge a clean report. Inspecting copied disks offline from a separate trusted inspector VM is the right long-term design (planned post-hackathon).
- **Air-gap isolation and probe limits:** Baseline and target clones never share a network — each gets its own private Virtax network, and PointSafe reads back `egress === false` from the control-plane `OciMachine` record rather than hardcoding `true`. However, the in-guest DNS/outbound probe is **best-effort telemetry only**: any failed lookup or HTTP request records `blocked`, and a compromised guest could fake it.
- **Source Points are immutable:** PointSafe only calls `disk.copy` and `machine.create(from: point)`; source Points and their frozen disks are never modified.
- **Bounded collection:** Priority ordering scans `.env*`, SSH keys, `.aws`, `.kube`, `.docker`, `/app`, `/opt`, `/root`, and `/home` before generic `/etc` or `/usr/local` files, but reads are still capped (`2500` files, `128 KiB`/file, `4 MiB` total; `256 KiB`/region and `8 MiB` total for `--include-proc-mem`). Files with a NUL byte in the first 512 bytes are skipped as binary. Paths containing literal newlines are split by `find -print`.
- **OCI Points only & best-effort cleanup:** Non-OCI Points are rejected. Cleanup handles `disks-not-said`, partial `Disk.Remove` failures, `calledOff`/`overtaken`, aborts, and label-based sweeps; if the control plane fails, leftover IDs are reported in `cleanup.*`.
- **Hosted viewer & selftest:** `serve-reports.mjs` serves read-only redacted reports with strict CSP, `X-Frame-Options: DENY`, `Permissions-Policy`, `nosniff`, and `GET`/`HEAD` only (`405` on others). `selftest.sh` runs every 15 minutes via `systemd` timer to verify `/health`, `/api/status`, traversal `404`, and all `57` tests.
- **Not a complete security guarantee:** PointSafe detects exposed secrets and state drift inside snapshots and live `/proc` state. It is not a CVE scanner, cannot prove absence of malware, and does not cover every possible custom secret format.

---

## License

Apache-2.0
